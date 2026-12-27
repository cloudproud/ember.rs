//! Every HTTP case of the operation standard through the real routers of axum and actix-web, judged by the standard's
//! own checker (tests/conformance/operations.py, needs Python 3).

use std::time::Duration;

use axum::body::Body;
use serde_json::{Map, Value, json};
use tower::ServiceExt as _;

use crate::tower::tests::Recorder;
use crate::{Client, Config, pb};

struct Case {
    name: String,
    /// The method the route is limited to, and its template below `mount`.
    route: Option<(Option<String>, String)>,
    mount: String,
    method: http::Method,
    target: String,
    response: u16,
    ends: String,
}

fn cases() -> Vec<Case> {
    let golden: Value = serde_json::from_str(include_str!("../tests/vectors/operations.json")).unwrap();
    let text = |v: &Value| v.as_str().unwrap_or("").to_owned();
    golden["cases"].as_array().unwrap().iter().map(|c| {
        let mount = text(&c["mount"]);
        let route = c["route"].as_str().map(|r| {
            let (method, path) = r.split_once(' ').map_or((None, r), |(m, p)| (Some(m.to_owned()), p));
            (method, path.strip_prefix(mount.as_str()).unwrap().to_owned())
        });
        Case {
            name: text(&c["name"]),
            route,
            mount,
            method: text(&c["request"]["method"]).parse().unwrap(),
            target: text(&c["request"]["target"]),
            response: c["response"].as_u64().unwrap_or(0) as u16,
            ends: text(&c["ends"]),
        }
    }).collect()
}

/// The protojson of an event, as far as the standard reads it.
fn protojson(e: &pb::Event) -> Value {
    let pairs = |p: &[pb::KeyValue]| p.iter().map(|p| json!({"key": p.key, "value": p.value})).collect::<Vec<_>>();
    let parts: Vec<_> = e.parts.iter().map(|p| json!({
        "name": p.name, "sourceWide": p.source_wide, "origin": p.origin().as_str_name(),
        "encoding": p.encoding().as_str_name(), "pairs": pairs(&p.pairs), "size": p.size.to_string(),
    })).collect();
    json!({
        "id": e.id, "ts": e.ts.to_string(), "traceId": e.trace_id, "spanId": e.span_id, "source": e.source,
        "operation": pairs(&e.operation), "unmatched": e.unmatched, "parts": parts, "clientAddress": e.client_address,
        "principal": e.principal, "actor": e.actor,
    })
}

fn check(adapter: &str, results: Map<String, Value>) {
    let file = std::env::temp_dir().join(format!("ember-operations-{adapter}-{}.json", std::process::id()));
    std::fs::write(&file, Value::Object(results).to_string()).unwrap();
    let checker = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/conformance/operations.py");
    let out = std::process::Command::new("python3").args([checker, "cases"]).arg(&file).output().unwrap();
    std::fs::remove_file(&file).unwrap();
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{adapter}: {report}{}", String::from_utf8_lossy(&out.stderr));
    println!("{adapter}: {report}");
}

fn recording() -> (Recorder, Client) {
    let recorder = Recorder::default();
    let client = Client::new(Config::new("shop").recorder(recorder.clone())).unwrap();
    (recorder, client)
}

fn outcome(recorder: &Recorder) -> Value {
    let events = recorder.events();
    assert!(events.len() <= 1, "one event per request");
    events.first().map_or(Value::Null, protojson)
}

/// A body that never ends: the client leaves while it is sent.
fn endless() -> impl futures_core::Stream<Item = Result<bytes::Bytes, std::io::Error>> + Send + 'static {
    struct Endless;
    impl futures_core::Stream for Endless {
        type Item = Result<bytes::Bytes, std::io::Error>;
        fn poll_next(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
            std::task::Poll::Pending
        }
    }
    Endless
}

#[tokio::test]
async fn axum_follows_the_operation_standard() {
    let mut results = Map::new();
    for case in cases() {
        let (recorder, client) = recording();
        let (status, ends) = (case.response, case.ends.clone());
        let handler = move || {
            let ends = ends.clone();
            async move {
                match ends.as_str() {
                    "handler_failed" => panic!("synthetic"),
                    "aborted_before_response" => std::future::pending().await,
                    _ => {}
                }
                let body = if ends == "aborted_after_headers" { Body::from_stream(endless()) } else { Body::empty() };
                http::Response::builder().status(status).body(body).unwrap()
            }
        };
        let app = match &case.route {
            Some((method, path)) => {
                let methods = match method {
                    Some(m) => {
                        let m = m.parse::<http::Method>().unwrap();
                        axum::routing::on(axum::routing::MethodFilter::try_from(m).unwrap(), handler)
                    }
                    None => axum::routing::any(handler),
                };
                let router = axum::Router::new().route(path, methods);
                if case.mount.is_empty() { router } else { axum::Router::new().nest(&case.mount, router) }
            }
            None if status == 404 => axum::Router::new(),
            None => axum::Router::new().fallback(handler),
        };
        let request = http::Request::builder().method(case.method).uri(&case.target).body(Body::empty()).unwrap();
        let answer = tokio::spawn(tokio::time::timeout(Duration::from_millis(200), app.layer(client.layer()).oneshot(request)));
        match answer.await {
            Ok(Ok(response)) => drop(response),
            Ok(Err(_)) => assert_eq!(case.ends, "aborted_before_response"),
            Err(_) => assert_eq!(case.ends, "handler_failed"),
        }
        results.insert(case.name, outcome(&recorder));
    }
    check("axum", results);
}

#[actix_rt::test]
async fn actix_follows_the_operation_standard() {
    use actix_web::body::BodyStream;
    use actix_web::{App, HttpResponse, HttpResponseBuilder, test, web};

    let mut results = Map::new();
    for case in cases() {
        let (recorder, client) = recording();
        let (status, ends) = (case.response, case.ends.clone());
        let handler = move || {
            let ends = ends.clone();
            async move {
                match ends.as_str() {
                    "handler_failed" => return Err(actix_web::error::ErrorInternalServerError("synthetic")),
                    "aborted_before_response" => std::future::pending().await,
                    _ => {}
                }
                let mut response = HttpResponseBuilder::new(actix_web::http::StatusCode::from_u16(status).unwrap());
                Ok(if ends == "aborted_after_headers" { response.body(BodyStream::new(endless())) } else { response.finish() })
            }
        };
        let app = App::new().wrap(client.actix());
        let app = match &case.route {
            Some((method, path)) => {
                let resource = web::resource(path.as_str());
                let resource = match method {
                    Some(m) => resource.route(web::method(m.parse().unwrap()).to(handler)),
                    None => resource.to(handler),
                };
                if case.mount.is_empty() { app.service(resource) } else { app.service(web::scope(&case.mount).service(resource)) }
            }
            None if status == 404 => app.default_service(web::to(HttpResponse::NotFound)),
            None => app.default_service(web::to(handler)),
        };
        let app = test::init_service(app).await;
        let request = test::TestRequest::with_uri(&case.target).method(case.method.as_str().parse().unwrap()).to_request();
        match tokio::time::timeout(Duration::from_millis(200), test::call_service(&app, request)).await {
            Ok(response) => drop(response),
            Err(_) => assert_eq!(case.ends, "aborted_before_response"),
        }
        results.insert(case.name, outcome(&recorder));
    }
    check("actix-web", results);
}
