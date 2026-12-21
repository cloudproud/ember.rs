//! The client against a local edge API: registration, signatures, sealing, retries and re-registration.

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

use crate::producer::tests::{NODE, registration, sealing_key};
use crate::{Client, Config, Key, pb};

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

/// The plaintext items of a sealed capture body, opened as the platform would (ADR 0020).
fn open(body: &[u8]) -> (pb::SealedBatch, Vec<pb::Event>) {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(body).read_to_end(&mut raw).unwrap();
    let batch = pb::SealedBatch::decode(raw.as_slice()).unwrap();
    let data_key = sealing_key().decrypt(rsa::Oaep::<Sha256>::new(), &batch.wrapped_key).unwrap();
    let node: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&NODE.replace('-', "")[2 * i..2 * i + 2], 16).unwrap()).collect();
    let events = batch
        .events
        .iter()
        .map(|ev| {
            let mut info = b"ember/v1/seal/item".to_vec();
            info.extend_from_slice(&ev.ordinal.to_be_bytes());
            let mut item_key = [0u8; 32];
            hkdf::Hkdf::<Sha256>::new(None, &data_key).expand(&info, &mut item_key).unwrap();
            let aad = [node.as_slice(), &batch.seal_id, &ev.ordinal.to_be_bytes()].concat();
            let cipher = aes_gcm::Aes256Gcm::new_from_slice(&item_key).unwrap();
            let plain = cipher.decrypt(&Default::default(), Payload { msg: &ev.sealed, aad: &aad }).unwrap();
            pb::Event::decode(plain.as_slice()).unwrap()
        })
        .collect();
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
    let app = axum::Router::new().fallback(|| async { "ok" }).layer(client.layer());
    let req = axum::http::Request::get(path).header("host", "shop.test").body(axum::body::Body::empty()).unwrap();
    let resp = app.oneshot(req).await.unwrap();
    axum::body::to_bytes(axum::body::Body::new(resp.into_body()), usize::MAX).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn registers_seals_retries_and_registers_again() {
    let seed = [9u8; 32];
    let edge = Shared::default();
    {
        let mut e = edge.lock().unwrap();
        e.enrollment = Some(SigningKey::from_bytes(&seed).verifying_key());
        e.answers = vec![StatusCode::SERVICE_UNAVAILABLE];
    }
    let app = axum::Router::new()
        .route("/base/v1/instances", axum::routing::post(instances))
        .route("/base/v1/capture", axum::routing::post(capture))
        .with_state(edge.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/base", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let key = Key::parse(&key_text(&url, seed)).unwrap();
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

    request(&client, "/a?secret=hunter2").await;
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
        let ops: Vec<&str> = events.iter().map(|e| e.operation.as_str()).collect();
        assert_eq!(ops, ["GET /a", "GET /b"]);
        assert_eq!(events[0].parts[1].pairs[0].value, "hunter2", "sealed evidence keeps the raw request");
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
        assert_eq!(open(&e.captures[3].1).1[0].operation, "GET /c");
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
