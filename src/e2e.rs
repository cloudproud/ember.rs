//! The client against a local edge API: registration, signatures, sealing, retries and re-registration.

mod access;

use std::io::Read as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use prost::Message;
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;

use crate::producer::tests::{NODE, registration, runtimes, sealing_key};
use crate::tower::tests::event;
use crate::{Actor, Client, Config, Key, pb, producer, redact};

const CREDENTIAL: [u8; 16] = [1, 155, 15, 79, 0, 0, 112, 0, 128, 0, 0, 0, 0, 0, 0, 1];
const INSTANCES: [&str; 2] = ["018e8a56-45dd-78e1-b18b-c3d41584c701", "018e8a56-45dd-78e1-b18b-c3d41584c702"];

#[derive(Default)]
struct Edge {
    enrollment: Option<VerifyingKey>,
    registrations: Vec<pb::InstanceRegistration>,
    /// Instance public keys by registration.
    keys: Vec<VerifyingKey>,
    /// Idempotency key and body of every capture request.
    captures: Vec<(String, Vec<u8>)>,
    /// Answers for the next capture requests, then 204.
    answers: Vec<StatusCode>,
}

type Shared = Arc<Mutex<Edge>>;

/// Verifies the request's signature by docs/contract.md, "Signatures".
fn verify(h: &HeaderMap, path: &str, body: &[u8], key: &VerifyingKey, keyid: &str, components: &[&str]) {
    let get = |n: &str| h.get(n).unwrap_or_else(|| panic!("no {n}")).to_str().unwrap();
    let digest = format!("sha-256=:{}:", STANDARD.encode(Sha256::digest(body)));
    assert_eq!(get("content-digest"), digest);
    let input = get("signature-input").strip_prefix("edge=").unwrap();
    let list = components.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(" ");
    assert!(input.starts_with(&format!("({list});created=")), "{input}");
    assert!(input.ends_with(&format!(";keyid=\"{keyid}\";alg=\"ed25519\"")), "{input}");
    let mut base = String::new();
    for c in components {
        let v = match *c {
            "@method" => "POST",
            "@path" => path,
            other => get(other),
        };
        base.push_str(&format!("\"{c}\": {v}\n"));
    }
    base.push_str(&format!("\"@signature-params\": {input}"));
    let sig = get("signature").strip_prefix("edge=:").unwrap().strip_suffix(':').unwrap();
    let sig = Signature::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
    key.verify_strict(base.as_bytes(), &sig).unwrap();
}

async fn instances(State(edge): State<Shared>, h: HeaderMap, body: Bytes) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut e = edge.lock().unwrap();
    verify(&h, "/base/v1/instances", &body, e.enrollment.as_ref().unwrap(), "019b0f4f-0000-7000-8000-000000000001", &[
        "@method",
        "@path",
        "content-digest",
    ]);
    let reg = pb::InstanceRegistration::decode(body).unwrap();
    e.keys.push(VerifyingKey::from_bytes(reg.public_key.as_slice().try_into().unwrap()).unwrap());
    let answer = registration(INSTANCES[e.registrations.len()]).encode_to_vec();
    e.registrations.push(reg);
    let mut headers = HeaderMap::new();
    headers.insert("date", httpdate::fmt_http_date(std::time::SystemTime::now()).parse().unwrap());
    (StatusCode::CREATED, headers, answer)
}

async fn capture(State(edge): State<Shared>, h: HeaderMap, body: Bytes) -> StatusCode {
    let mut e = edge.lock().unwrap();
    assert_eq!(h["content-encoding"], "gzip");
    assert_eq!(h["content-type"], "application/x-protobuf");
    let n = e.registrations.len();
    let key = e.keys[n - 1];
    verify(&h, "/base/v1/capture", &body, &key, INSTANCES[n - 1], &[
        "@method",
        "@path",
        "content-digest",
        "idempotency-key",
    ]);
    e.captures.push((h["idempotency-key"].to_str().unwrap().to_owned(), body.to_vec()));
    if e.answers.is_empty() { StatusCode::NO_CONTENT } else { e.answers.remove(0) }
}

/// Decrypts one sealed item as the platform would (ADR 0020).
fn decrypt(batch: &pb::SealedBatch, ordinal: u32, sealed: &[u8]) -> Vec<u8> {
    let data_key = sealing_key().decrypt(rsa::Oaep::<Sha256>::new(), &batch.wrapped_key).unwrap();
    let mut info = b"ember/v1/seal/item".to_vec();
    info.extend_from_slice(&ordinal.to_be_bytes());
    let mut item_key = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, &data_key).expand(&info, &mut item_key).unwrap();
    let aad = [batch.node.as_slice(), &batch.seal_id, &ordinal.to_be_bytes()].concat();
    let cipher = aes_gcm::Aes256Gcm::new_from_slice(&item_key).unwrap();
    cipher.decrypt(&Default::default(), Payload { msg: sealed, aad: &aad }).unwrap()
}

/// The events of a sealed batch.
fn events(batch: &pb::SealedBatch) -> Vec<pb::Event> {
    batch.events.iter().map(|e| pb::Event::decode(decrypt(batch, e.ordinal, &e.sealed).as_slice()).unwrap()).collect()
}

/// A sealed capture body and its events.
fn open(body: &[u8]) -> (pb::SealedBatch, Vec<pb::Event>) {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(body).read_to_end(&mut raw).unwrap();
    let batch = pb::SealedBatch::decode(raw.as_slice()).unwrap();
    let events = events(&batch);
    (batch, events)
}

fn key_text(url: &str, seed: [u8; 32]) -> String {
    let msg = pb::ConnectionKey {
        platform_url: url.into(),
        credential: CREDENTIAL.to_vec(),
        enrollment: Some(pb::connection_key::Enrollment::EnrollmentSeed(seed.to_vec())),
    }
    .encode_to_vec();
    let mut raw = msg.clone();
    raw.extend_from_slice(&crc32fast::hash(&msg).to_be_bytes());
    format!("emberkey1_{}", URL_SAFE_NO_PAD.encode(raw))
}

async fn wait(what: &str, f: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn request(client: &Client, path: &str) {
    let req = axum::http::Request::get(path).header("host", "shop.test").body(axum::body::Body::empty()).unwrap();
    serve(client, req).await;
}

/// Sends `req` through the layer to a handler that knows its principal.
async fn serve(client: &Client, req: axum::http::Request<axum::body::Body>) {
    let handler = || async {
        crate::set_principal("42");
        "ok"
    };
    let resp = axum::Router::new().fallback(handler).layer(client.layer()).oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(axum::body::Body::new(resp.into_body()), usize::MAX).await.unwrap();
    assert_eq!(body, "ok");
}

/// Starts an edge API that gives `answers` to the first capture requests. Returns it and a connection key for it.
async fn start(answers: Vec<StatusCode>) -> (Shared, Key) {
    let seed = [9u8; 32];
    let enrollment = Some(SigningKey::from_bytes(&seed).verifying_key());
    let edge = Shared::new(Mutex::new(Edge { enrollment, answers, ..Default::default() }));
    let app = axum::Router::new()
        .route("/base/v1/instances", axum::routing::post(instances))
        .route("/base/v1/capture", axum::routing::post(capture))
        .with_state(edge.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/base", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (edge, Key::parse(&key_text(&url, seed)).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn registers_seals_retries_and_registers_again() {
    let (edge, key) = start(vec![StatusCode::SERVICE_UNAVAILABLE]).await;
    let client = Client::new(Config::new("shop").key(key).instance_param("region", "eu-west")).unwrap();
    wait("registration", || client.instance_id().is_some()).await;
    assert_eq!(client.instance_id().as_deref(), Some(INSTANCES[0]));
    {
        let e = edge.lock().unwrap();
        let reg = &e.registrations[0];
        assert_eq!((reg.node.as_str(), reg.kind.as_str()), ("shop", "service"));
        assert_eq!(reg.credential, "019b0f4f-0000-7000-8000-000000000001");
        assert_eq!(reg.params["sdk"], "rust");
        assert_eq!(reg.params["region"], "eu-west");
        assert_eq!(reg.params["ip"], "127.0.0.1");
    }

    request(&client, "/a?q=hunter2&secret=s3cret").await;
    request(&client, "/b").await;
    wait("delivery after a 503", || client.stats().sent == 2).await;
    {
        let e = edge.lock().unwrap();
        assert_eq!(e.captures.len(), 2);
        assert_eq!(e.captures[0], e.captures[1], "a retry resends the same bytes under the same key");
        assert!(!e.captures[0].1.windows(7).any(|w| w == b"hunter2"));
        let (batch, events) = open(&e.captures[0].1);
        assert_eq!(batch.node, NODE.replace('-', "").as_bytes().chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect::<Vec<_>>());
        assert_eq!(batch.key_version, 3);
        let ops: Vec<String> = events.iter().map(crate::http::operation_text).collect();
        assert_eq!(ops, ["method=GET route=/a", "method=GET route=/b"]);
        let query: Vec<&str> = events[0].parts[1].pairs.iter().map(|p| p.value.as_str()).collect();
        assert_eq!(query, ["hunter2", "[redacted]"], "sealed evidence keeps the request except its secrets");
        assert_eq!(events[0].principal, "42");
    }

    // A refused instance registers again with a new instance key and resends the batch.
    edge.lock().unwrap().answers = vec![StatusCode::UNAUTHORIZED];
    request(&client, "/c").await;
    wait("re-registration and delivery", || client.stats().sent == 3).await;
    {
        let e = edge.lock().unwrap();
        assert_eq!(e.registrations.len(), 2);
        assert_ne!(e.keys[0], e.keys[1]);
        assert_eq!(e.captures[2].0, e.captures[3].0);
        assert_eq!(crate::http::operation_text(&open(&e.captures[3].1).1[0]), "method=GET route=/c");
    }
    assert_eq!(client.instance_id().as_deref(), Some(INSTANCES[1]));

    request(&client, "/d").await;
    client.close(Duration::from_secs(5)).await.unwrap();
    let stats = client.stats();
    assert_eq!((stats.events, stats.sent, stats.unsent, stats.refused), (4, 4, 0, 0));
    // Items captured after close are not sent.
    request(&client, "/e").await;
    assert_eq!(client.stats().unsent, 1);
}

/// Every registration's producer redacts, with both runtimes.
#[tokio::test(flavor = "multi_thread")]
async fn redacts_before_sealing() {
    for runtime in runtimes() {
        let (edge, key) = start(vec![StatusCode::NO_CONTENT, StatusCode::UNAUTHORIZED]).await;
        let config = Config::new("shop")
            .key(key)
            .runtime(runtime)
            .redact("query.*, !query.limit, header.referer")
            .identity_key("0123456789abcdef0123456789abcdef\n")
            .actor(Actor::header("x-api-key"));
        assert!(!format!("{config:?}").contains("0123456789abcdef"));
        let client = Client::new(config).unwrap();
        // The second request's 401 makes the client register again; the third is sealed by the new producer.
        for sent in 1..=3 {
            let req = axum::http::Request::get("/a?q=private-q&limit=10")
                .header("host", "shop.test")
                .header("referer", "https://private-referer.test/")
                .header("x-api-key", "private-key")
                .body(axum::body::Body::empty())
                .unwrap();
            serve(&client, req).await;
            wait("delivery", || client.stats().sent == sent).await;
        }
        let e = edge.lock().unwrap();
        assert_eq!((e.registrations.len(), e.captures.len()), (2, 4), "{runtime:?}");
        for (_, body) in &e.captures {
            let ev = &open(body).1[0];
            assert!(!format!("{ev:?}").contains("private-"), "{runtime:?}: {ev:?}");
            let query: Vec<&str> = ev.parts[1].pairs.iter().map(|p| p.value.as_str()).collect();
            assert_eq!(query, ["[redacted]", "10"], "{runtime:?}");
            // printf %s user:42 | openssl dgst -sha256 -hmac 0123456789abcdef0123456789abcdef
            assert_eq!(ev.principal, "7d17066ef1888f6cf99a90aa3bde0f5a255676f149f6c7416f96b53d7771b5f9", "{runtime:?}");
            assert_eq!(ev.actor.len(), 64, "{runtime:?}: a credential as actor key is hashed too");
        }
    }
}

/// The runtime's redaction vectors, sealed and opened, with both runtimes. A service captures no database events:
/// its producer drops them.
#[test]
fn redaction_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/redact.json")).unwrap();
    let registration = registration(INSTANCES[0]).encode_to_vec();
    for runtime in runtimes() {
        for v in vectors.as_array().unwrap().iter().filter(|v| v["event"]["source"] == "http") {
            let name = v["name"].as_str().unwrap();
            let settings = redact::encode(
                v["rules"].as_str().unwrap_or_default().to_owned(),
                v["identity_key"].as_str().map(str::as_bytes),
            )
            .unwrap();
            let mut producer = producer::new(runtime, &registration, settings.as_ref().map(|s| s.as_slice())).unwrap();
            let item = Some(pb::capture::Item::Event(event(&v["event"])));
            let mut sealed = Vec::new();
            producer.seal(&pb::CaptureBatch { items: vec![pb::Capture { item }] }.encode_to_vec(), &mut sealed).unwrap();
            let batch = pb::SealedBatch::decode(sealed.as_slice()).unwrap();
            assert_eq!(events(&batch), [event(&v["sealed"])], "{runtime:?}: {name}");
        }
    }
}

/// The runtime's redaction vectors for spans, which use maps and arrays that only [`Client::export_spans`] can carry.
#[cfg(feature = "opentelemetry")]
#[test]
fn span_redaction_vectors() {
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::trace::v1::ResourceSpans;

    // The vectors leave out the ids a span needs to be kept.
    let spans = |v: &serde_json::Value| {
        let mut spans: ResourceSpans = serde_json::from_value(v.clone()).unwrap();
        for span in spans.scope_spans.iter_mut().flat_map(|s| &mut s.spans) {
            (span.trace_id, span.span_id) = (vec![1; 16], vec![2; 8]);
        }
        spans
    };
    let vectors: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/redact-spans.json")).unwrap();
    let registration = registration(INSTANCES[0]).encode_to_vec();
    for runtime in runtimes() {
        for v in vectors.as_array().unwrap() {
            let name = v["name"].as_str().unwrap();
            let settings = redact::encode(v["rules"].as_str().unwrap_or_default().to_owned(), None).unwrap();
            let mut producer = producer::new(runtime, &registration, settings.as_ref().map(|s| s.as_slice())).unwrap();
            let otlp = ExportTraceServiceRequest { resource_spans: vec![spans(&v["spans"])] }.encode_to_vec();
            let item = Some(pb::capture::Item::Traces(pb::TraceExport { otlp, ..Default::default() }));
            let mut sealed = Vec::new();
            producer.seal(&pb::CaptureBatch { items: vec![pb::Capture { item }] }.encode_to_vec(), &mut sealed).unwrap();
            let batch = pb::SealedBatch::decode(sealed.as_slice()).unwrap();
            assert_eq!(batch.spans.len(), 1, "{runtime:?}: {name}");
            let got = ResourceSpans::decode(decrypt(&batch, 0, &batch.spans[0].sealed).as_slice()).unwrap();
            assert_eq!(got.scope_spans, spans(&v["sealed"]).scope_spans, "{runtime:?}: {name}");
        }
    }
}

/// Sends a request through the layer of a client with `rules` and returns the event the edge API received.
async fn exported(rules: &str, req: axum::http::Request<axum::body::Body>) -> pb::Event {
    observed(rules, req).await.1
}

/// The same with its observation.
async fn observed(rules: &str, req: axum::http::Request<axum::body::Body>) -> (pb::Observation, pb::Event) {
    let (edge, key) = start(vec![]).await;
    let client = Client::new(Config::new("shop").key(key).redact(rules)).unwrap();
    serve(&client, req).await;
    wait("delivery", || client.stats().sent == 1).await;
    let e = edge.lock().unwrap();
    let (mut batch, mut events) = open(&e.captures[0].1);
    (batch.events.remove(0).observation.unwrap(), events.remove(0))
}

fn pairs(part: &pb::Part) -> Vec<(&str, &str)> {
    part.pairs.iter().map(|p| (p.key.as_str(), p.value.as_str())).collect()
}

const BODY: &str = r#"{"user":{"password":"private-1","id":7},"token":{"value":"private-2"},"value":"blue","items":[{"api_key":"private-3","sku":"x"}],"card":{"value":"named-1","type":"debit"},"color":"red"}"#;

fn json_request() -> axum::http::Request<axum::body::Body> {
    axum::http::Request::post("/a?q=shoes&value=blue&access_token=private-4&voucher=named-2&signature=private-8&next=https://u:private-9@pay.test/?otp=private-0%26page=2")
        .header("host", "shop.test")
        .header("authorization", "Bearer private-5")
        .header("cookie", "sid=private-6")
        .header("x-api-key", "private-7")
        .header("referer", "https://shop.test/?q=named-3")
        .header("user-agent", "curl")
        .header("content-type", "application/json")
        .header("content-length", BODY.len())
        .body(BODY.into())
        .unwrap()
}

/// Without settings, values under secret names never leave the process, and a field named `value` does.
#[tokio::test(flavor = "multi_thread")]
async fn secret_names_are_redacted_by_default() {
    let ev = exported("", json_request()).await;
    assert!(!format!("{ev:?}").contains("private-"));
    assert_eq!(
        pairs(&ev.parts[1]),
        [("q", "shoes"), ("value", "blue"), ("access_token", "[redacted]"), ("voucher", "named-2"),
            ("signature", "[redacted]"),
            ("next", "https://u:[redacted]@pay.test/?otp=[redacted]&page=2"),
        ]
    );
    let headers = pairs(&ev.parts[2]);
    for header in [("authorization", "16"), ("cookie", "13"), ("x-api-key", "[redacted]"), ("user-agent", "curl")] {
        assert!(headers.contains(&header), "{header:?}: {headers:?}");
    }
    let body: serde_json::Value = serde_json::from_slice(&ev.parts[3].data).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "user": {"password": "[redacted]", "id": 7},
            "token": {"value": "[redacted]"},
            "value": "blue",
            "items": [{"api_key": "[redacted]", "sku": "x"}],
            "card": {"value": "named-1", "type": "debit"},
            "color": "red",
        })
    );
}

/// The platform gets hashes of what the client's software shows, and nothing of it under the README's opt-out.
#[tokio::test(flavor = "multi_thread")]
async fn a_fingerprint_is_hashed_and_can_be_left_out() {
    let keys = |o: &pb::Observation| o.fingerprint.iter().map(|t| t.key.clone()).collect::<Vec<_>>();
    let (observation, ev) = observed("", json_request()).await;
    assert_eq!(keys(&observation), ["http.headers", "http.user_agent"]);
    assert_eq!((ev.fingerprint[0].value.as_str(), observation.duration_us), ("host,user-agent", ev.duration_us));
    assert!(ev.duration_us > 0);

    let (observation, ev) = observed("fingerprint, header.user-agent", json_request()).await;
    assert_eq!(keys(&observation), [""; 0]);
    assert_eq!(ev.fingerprint[0].value, "[redacted]");
    assert!(pairs(&ev.parts[2]).contains(&("user-agent", "[redacted]")));
}

/// The README's rules reach what the default names do not, and nothing else.
#[tokio::test(flavor = "multi_thread")]
async fn rules_name_further_secrets() {
    let ev = exported("body.card.value, query.voucher, header.referer", json_request()).await;
    assert!(!format!("{ev:?}").contains("private-"));
    assert!(!format!("{ev:?}").contains("named-"));
    assert_eq!(pairs(&ev.parts[1])[..2], [("q", "shoes"), ("value", "blue")]);
    assert!(pairs(&ev.parts[2]).contains(&("user-agent", "curl")));
    let body: serde_json::Value = serde_json::from_slice(&ev.parts[3].data).unwrap();
    assert_eq!(body["card"], serde_json::json!({"value": "[redacted]", "type": "debit"}));
    assert_eq!((&body["value"], &body["color"]), (&"blue".into(), &"red".into()));
}

#[tokio::test(flavor = "multi_thread")]
async fn forms_are_redacted_by_field() {
    let form = "user%5Bpassword%5D=private-1&value=blue&x=1";
    let req = axum::http::Request::post("/login")
        .header("host", "shop.test")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("content-length", form.len())
        .body(form.into())
        .unwrap();
    let ev = exported("", req).await;
    assert_eq!(ev.parts[3].data, b"user%5Bpassword%5D=[redacted]&value=blue&x=1");
}

/// Spans leave through the OpenTelemetry exporter with span, event and resource attributes redacted.
#[cfg(feature = "opentelemetry")]
#[tokio::test(flavor = "multi_thread")]
async fn spans_are_redacted_before_sealing() {
    use opentelemetry::KeyValue;
    use opentelemetry::trace::{Span as _, SpanKind, Tracer as _, TracerProvider as _};
    use opentelemetry_proto::tonic::common::v1::{KeyValue as Attribute, any_value};
    use opentelemetry_proto::tonic::trace::v1::ResourceSpans;

    fn value<'a>(attributes: &'a [Attribute], key: &str) -> &'a str {
        let attribute = attributes.iter().find(|a| a.key == key).unwrap_or_else(|| panic!("no {key}"));
        match attribute.value.as_ref().and_then(|v| v.value.as_ref()) {
            Some(any_value::Value::StringValue(s)) => s,
            other => panic!("{key}: {other:?}"),
        }
    }

    let (edge, key) = start(vec![]).await;
    let rules = "span.app.card, event.exception.message";
    let client = Client::new(Config::new("shop").key(key).redact(rules)).unwrap();
    let resource = opentelemetry_sdk::Resource::builder_empty()
        .with_attributes([KeyValue::new("deploy.token", "private-1"), KeyValue::new("service.version", "1.2.3")])
        .build();
    let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_resource(resource)
        .with_simple_exporter(client.span_exporter())
        .build();
    let tracer = provider.tracer("test");
    let mut span = tracer.span_builder("request").with_kind(SpanKind::Server).start(&tracer);
    span.set_attribute(KeyValue::new("http.route", "/orders/{id}"));
    span.set_attribute(KeyValue::new("app.session_id", "private-2"));
    span.set_attribute(KeyValue::new("url.full", "https://user:private-3@pay.test/?sig=private-6&page=2"));
    span.set_attribute(KeyValue::new("app.card", "private-7"));
    span.set_attribute(KeyValue::new("app.value", "blue"));
    span.add_event(
        "exception",
        vec![
            KeyValue::new("exception.message", "refused private-4"),
            KeyValue::new("db.password", "private-5"),
            KeyValue::new("exception.type", "Refused"),
        ],
    );
    span.end();
    wait("delivery", || client.stats().sent == 1).await;

    let e = edge.lock().unwrap();
    let (batch, _) = open(&e.captures[0].1);
    assert!(!format!("{batch:?}").contains("private-"));
    let item = &batch.spans[0];
    let export = ResourceSpans::decode(decrypt(&batch, item.ordinal, &item.sealed).as_slice()).unwrap();
    assert!(!format!("{export:?}").contains("private-"), "{export:?}");
    let resource = &export.resource.as_ref().unwrap().attributes;
    assert_eq!((value(resource, "deploy.token"), value(resource, "service.version")), ("[redacted]", "1.2.3"));
    let span = &export.scope_spans[0].spans[0];
    for (key, want) in [
        ("http.route", "/orders/{id}"),
        ("app.session_id", "[redacted]"),
        ("url.full", "https://user:[redacted]@pay.test/?sig=[redacted]&page=2"),
        ("app.card", "[redacted]"),
        ("app.value", "blue"),
    ] {
        assert_eq!(value(&span.attributes, key), want);
    }
    let event = &span.events[0].attributes;
    assert_eq!(value(event, "exception.message"), "[redacted]");
    assert_eq!(value(event, "db.password"), "[redacted]");
    assert_eq!(value(event, "exception.type"), "Refused");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_rules_send_nothing() {
    for runtime in runtimes() {
        let (edge, key) = start(vec![]).await;
        let client = Client::new(Config::new("shop").key(key).runtime(runtime).redact("query.q, !")).unwrap();
        request(&client, "/a").await;
        // The client gives up instead of registering again, and requests are still served.
        wait("the refusal", || client.stats().unsent == 1).await;
        request(&client, "/b").await;
        client.close(Duration::from_secs(5)).await.unwrap();
        let stats = client.stats();
        assert_eq!((stats.sent, stats.unsent, stats.errors), (0, 2, 1), "{runtime:?}");
        let e = edge.lock().unwrap();
        assert_eq!((e.registrations.len(), e.captures.len()), (1, 0), "{runtime:?}");
    }
}

#[tokio::test]
async fn close_reports_unsent_items() {
    // Nothing listens on this port: registration never succeeds.
    let key = Key::parse(&key_text("http://127.0.0.1:9/", [9u8; 32])).unwrap();
    let client = Client::new(Config::new("shop").key(key)).unwrap();
    request(&client, "/a").await;
    let err = client.close(Duration::from_millis(200)).await.unwrap_err();
    assert!(err.to_string().contains("1 captured items"), "{err}");
    assert_eq!(client.stats().unsent, 1);
}
