//! The runtime's access vectors, in the protobuf JSON mapping.

use prost::Message;
use serde_json::Value;

use super::{INSTANCES, events, registration, runtimes};
use crate::{pb, producer, redact};

fn list<T>(v: &Value, read: fn(&Value) -> T) -> Vec<T> {
    v.as_array().map_or_else(Vec::new, |a| a.iter().map(read).collect())
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

fn truth(v: &Value) -> bool {
    v.as_bool().unwrap_or_default()
}

fn uint32(v: &Value) -> u32 {
    v.as_u64().unwrap_or_default().try_into().unwrap()
}

// Protobuf JSON writes 64-bit integers as decimal strings.
fn uint64(v: &Value) -> u64 {
    v.as_str().map_or(0, |s| s.parse().unwrap())
}

fn cell(v: &Value) -> pb::Cell {
    use pb::cell::Value::{Number, Text, Truth};
    let value = if let Some(b) = v["truth"].as_bool() {
        Some(Truth(b))
    } else if let Some(n) = v["number"].as_str() {
        Some(Number(n.parse().unwrap()))
    } else {
        v["text"].as_str().map(|s| Text(s.into()))
    };
    pb::Cell { value }
}

fn rows(v: &Value) -> pb::Rows {
    pb::Rows { columns: list(&v["columns"], text), cells: list(&v["cells"], cell) }
}

fn claim(v: &Value) -> pb::Claim {
    pb::Claim { name: text(&v["name"]), allowed: truth(&v["allowed"]), kind: text(&v["kind"]) }
}

fn access(v: &Value) -> pb::Access {
    pb::Access {
        who: v.get("who").map(rows),
        statements: list(&v["statements"], |s| pb::Statement {
            text: text(&s["text"]),
            mysql: truth(&s["mysql"]),
            bound: list(&s["bound"], cell),
            names: list(&s["names"], text),
            count: uint64(&s["count"]),
            rows: s.get("rows").map(rows),
        }),
        claims: list(&v["claims"], claim),
        partial: truth(&v["partial"]),
    }
}

fn form(v: &Value) -> i32 {
    pb::Form::from_str_name(v.as_str().unwrap()).unwrap() as i32
}

fn missing(v: &Value) -> pb::Missing {
    pb::Missing {
        by: text(&v["by"]),
        with: list(&v["with"], |a| pb::Asked {
            column: text(&a["column"]),
            form: form(&a["form"]),
            hash: uint64(&a["hash"]),
        }),
        since: list(&v["since"], text),
        filled: list(&v["filled"], text),
    }
}

fn touched(v: &Value) -> pb::Touched {
    pb::Touched {
        did: pb::Did::from_str_name(v["did"].as_str().unwrap()).unwrap() as i32,
        kind: text(&v["kind"]),
        count: uint64(&v["count"]),
        columns: list(&v["columns"], text),
        given: uint32(&v["given"]),
        forms: list(&v["forms"], form),
        hashes: list(&v["hashes"], uint64),
        same: list(&v["same"], uint32),
        cells: list(&v["cells"], uint32),
        records: list(&v["records"], uint64),
        alone: list(&v["alone"], truth),
        met: list(&v["met"], uint32),
        asked: list(&v["asked"], truth),
        missing: list(&v["missing"], missing),
    }
}

fn observed(v: &Value) -> Option<pb::ObservedAccess> {
    (!v.is_null()).then(|| pb::ObservedAccess {
        who: list(&v["who"], |t| pb::ObservedTrait {
            name: text(&t["name"]),
            form: form(&t["form"]),
            hash: uint64(&t["hash"]),
        }),
        touched: list(&v["touched"], touched),
        claims: list(&v["claims"], claim),
        partial: truth(&v["partial"]),
        known: Vec::new(), // Only the platform may add these.
    })
}

/// The public API through the middleware and queue, not a prebuilt Access message.
#[cfg(feature = "axum")]
#[tokio::test(flavor = "multi_thread")]
async fn roles_permissions_and_references() {
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt as _;
    use crate::{Client, Config, Statement, claim, record_statement, set_person, set_principal};

    for runtime in runtimes() {
        let (edge, key) = super::start(vec![]).await;
        let rec = crate::tower::tests::Recorder::default();
        let client = Client::new(Config::new("shop").key(key).runtime(runtime).recorder(rec.clone())
            .identity_key(vec![7; 32]).redact("access.who.internal, access.orders.note")).unwrap();
        let app = Router::new().route("/orders", get(|| async {
            record_statement(Statement {
                text: "SELECT user_id, team_id FROM memberships WHERE user_id = $1",
                bound: &[7.into()], columns: &["user_id", "team_id"], rows: &[&[7.into(), 42.into()]],
                ..Default::default()
            });
            set_principal("user:7");
            let mut row = vec![("description", "Some text".into()); 60];
            row.extend([("role", "manager".into()), ("id", 7.into()), ("token", "private".into()),
                ("internal", "sensitive".into())]);
            set_person(&row);
            claim("orders.list", true, "orders");
            claim("orders.edit", false, "orders");
            let a = crate::access().unwrap();
            tokio::spawn(async move {
                assert!(crate::access().is_none());
                a.record_statement(Statement {
                    text: "SELECT id, team_id, note FROM orders WHERE team_id = :team",
                    bound: &[42.into()], names: &["team"], columns: &["id", "team_id", "note"],
                    rows: &[&[19.into(), 42.into(), "confidential".into()]], ..Default::default()
                });
            }).await.unwrap();
            record_statement(Statement {
                text: "SELECT id FROM grants WHERE active = :active AND user_id = ?",
                bound: &[true.into(), 7.into()], names: &["active", ""], ..Default::default()
            });
            record_statement(Statement { text: "SELECT user_id FROM sessions", ..Default::default() });
            "ok"
        })).layer(client.layer());
        drop(app.oneshot(Request::get("/orders").body(Body::empty()).unwrap()).await.unwrap());
        super::wait("delivery", || client.stats().sent == 1).await;
        let recorded = rec.events();
        assert_eq!(recorded[0].principal, "user:7");
        assert!(recorded[0].access.is_none());
        let e = edge.lock().unwrap();
        let (batch, events) = super::open(&e.captures[0].1);
        assert!(events[0].access.is_none());
        assert_eq!(events[0].principal.len(), 64);
        let observation = batch.events[0].observation.as_ref().unwrap();
        let access = observation.access.as_ref().unwrap();
        assert!(access.known.is_empty() && !access.partial);
        let names: Vec<_> = access.who.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["id", "role"]);
        assert_ne!(access.who[1].hash, 0);
        let permissions: Vec<_> = access.claims.iter().map(|c| (c.name.as_str(), c.allowed)).collect();
        assert_eq!(permissions, [("orders.list", true), ("orders.edit", false)]);
        let kinds: Vec<_> = access.touched.iter().map(|t| t.kind.as_str()).collect();
        assert_eq!(kinds, ["memberships", "orders", "grants"]);
        let [membership, orders, grants] = access.touched.as_slice() else { unreachable!() };
        assert_eq!(membership.asked, [true]);
        assert!(membership.same.contains(&1));
        assert_eq!(grants.missing[0].by, "user_id");
        assert_eq!(grants.missing[0].with[0].column, "active");
        let at = |t: &pb::Touched, name: &str| t.cells[t.columns.iter().position(|c| c == name).unwrap()] as usize - 1;
        let team = membership.met[at(membership, "team_id")];
        assert_ne!(team, 0);
        assert_eq!(orders.met[at(orders, "team_id")], team);
        assert_eq!(orders.hashes[at(orders, "note")], 0);
        let bytes = observation.encode_to_vec();
        for raw in ["manager", "private", "sensitive", "confidential", "SELECT", "user:7"] {
            assert!(!bytes.windows(raw.len()).any(|w| w == raw.as_bytes()));
        }
    }
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn principal_fallback_is_optional_and_request_local() {
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt as _;
    use crate::{Client, Config, set_person, set_principal};

    for enabled in [true, false] {
        let rec = crate::tower::tests::Recorder::default();
        let client = Client::new(Config::new("shop").access(enabled).recorder(rec.clone())).unwrap();
        let app = Router::new()
            .route("/one", get(|| async { set_person(&[("id", 42.into())]); }))
            .route("/two", get(|| async { set_person(&[("id", 7.into())]); set_principal("custom"); }))
            .route("/anon", get(|| async {}))
            .layer(client.layer());
        for path in ["/one", "/two", "/anon"] {
            drop(app.clone().oneshot(Request::get(path).body(Body::empty()).unwrap()).await.unwrap());
        }
        let recorded = rec.events();
        let ids: Vec<_> = recorded.iter().map(|e| e.principal.as_str()).collect();
        assert_eq!(ids, [if enabled { "42" } else { "" }, "custom", ""]);
        assert!(recorded.iter().all(|e| e.access.is_none()));
    }
}

#[cfg(all(feature = "axum", feature = "actix-web"))]
#[actix_rt::test]
async fn streaming_responses_still_belong_to_their_request() {
    use actix_web::{App, HttpResponse, test, web};
    use axum::{Router, body::Body, http::Request, routing::get};
    use tower::ServiceExt as _;
    use std::{pin::Pin, task::{Context, Poll}};

    struct Orders;
    impl futures_core::Stream for Orders {
        type Item = Result<bytes::Bytes, std::io::Error>;

        fn poll_next(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            crate::set_person(&[("id", 17.into())]);
            Poll::Ready(None)
        }
    }

    let recorder = crate::tower::tests::Recorder::default();
    let client = crate::Client::new(crate::Config::new("shop").recorder(recorder.clone())).unwrap();
    let app = Router::new().route("/", get(|| async { Body::from_stream(Orders) })).layer(client.layer());
    let res = app.oneshot(Request::get("/").body(Body::empty()).unwrap()).await.unwrap();
    assert!(axum::body::to_bytes(res.into_body(), 100).await.unwrap().is_empty());

    let app = test::init_service(App::new().wrap(client.actix()).route("/",
        web::get().to(|| async { HttpResponse::Ok().streaming(Orders) }))).await;
    let req = test::TestRequest::get().uri("/").to_request();
    assert!(test::call_and_read_body(&app, req).await.is_empty());
    let events = recorder.events();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|e| e.principal == "17" && e.access.is_none()));
    assert!(crate::access().is_none());
}

/// What the platform can read, and that no access reaches the sealed evidence.
#[test]
fn access_vectors() {
    let file: Value = serde_json::from_str(include_str!("../../tests/vectors/access.json")).unwrap();
    let mut reg = registration(INSTANCES[0]);
    let hex = file["hash_key"].as_str().unwrap().as_bytes();
    assert_eq!(hex.len(), 2 * reg.hash_key.len());
    for (byte, pair) in reg.hash_key.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    }
    let registration = reg.encode_to_vec();
    let runtimes = runtimes();
    let vectors = file["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());
    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let settings = redact::encode(text(&v["rules"]), v["identity_key"].as_str().map(str::as_bytes)).unwrap();
        let event = pb::Event {
            id: "1".into(),
            source: "http".into(),
            operation: [("method", "GET"), ("route", "/")]
                .map(|(key, value)| pb::KeyValue { key: key.into(), value: value.into() })
                .into(),
            access: Some(access(&v["access"])),
            ..Default::default()
        };
        let item = Some(pb::capture::Item::Event(event));
        let batch = pb::CaptureBatch { items: vec![pb::Capture { item }] }.encode_to_vec();
        let expected = observed(v.get("observed").unwrap());
        for &runtime in &runtimes {
            let mut producer = producer::new(runtime, &registration, settings.as_ref().map(|s| s.as_slice())).unwrap();
            let mut sealed = Vec::new();
            producer.seal(&batch, &mut sealed).unwrap();
            let sealed = pb::SealedBatch::decode(sealed.as_slice()).unwrap();
            assert_eq!(sealed.events.len(), 1, "{runtime:?}: {name}");
            let observation = sealed.events[0].observation.as_ref().unwrap();
            assert!(observation.access == expected, "{runtime:?}: {name}: observed access differs");
            assert!(events(&sealed)[0].access.is_none(), "{runtime:?}: {name}: access in evidence");
        }
    }
}
