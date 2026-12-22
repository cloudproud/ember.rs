use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use envoy_types::pb::envoy::config::core::v3::{HeaderMap, HeaderValue};
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_client::ExternalProcessorClient;
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::ExternalProcessorServer;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request as Part;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response as Reply;
use envoy_types::pb::envoy::service::ext_proc::v3::{HttpBody, HttpHeaders, ProcessingRequest, ProcessingResponse};
use envoy_types::pb::google::protobuf::value::Kind;
use envoy_types::pb::google::protobuf::{Struct, Value};
use tokio_stream::StreamExt as _;

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::TraceService as _;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, span::SpanKind};

use crate::processor::{Processor, Routes};
use crate::spans::{Finished, Key, Spans, WAIT};

/// The captured events' bytes.
#[derive(Clone, Default)]
struct Recorder(Arc<Mutex<Vec<u8>>>);

impl Write for Recorder {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Recorder {
    fn holds(&self, text: &str) -> bool {
        self.0.lock().unwrap().windows(text.len()).any(|w| w == text.as_bytes())
    }

    /// Whether an event has the response part `status`, `size`.
    fn response(&self, status: &str, size: &str) -> bool {
        let pair = |key: &str, value: &str| {
            let (k, v) = (key.len() as u8, value.len() as u8);
            [&[0x0a, k], key.as_bytes(), &[0x12, v], value.as_bytes()].concat()
        };
        let (status, size) = (pair("status", status), pair("size", size));
        let events = self.0.lock().unwrap();
        let has = |part: &[u8]| events.windows(part.len()).any(|w| w == part);
        has(&status) && has(&size)
    }
}

/// Plays `parts` to a processor as Envoy would, then ends the stream. Returns the replies, the number of events and
/// what was recorded.
async fn play(routes: &str, shadow: bool, parts: Vec<Part>) -> (Vec<ProcessingResponse>, u64, Recorder) {
    let recorder = Recorder::default();
    let config = ember::Config::new("test").recorder(recorder.clone()).trusted_proxies(["10.0.0.0/8"]);
    let ember = ember::Client::new(config).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let spans = Spans::new(ember.clone());
    let processor = Processor { ember: ember.clone(), routes: Routes::parse(routes).unwrap(), spans };
    tokio::spawn(tonic::transport::Server::builder().add_service(ExternalProcessorServer::new(processor)).serve(addr));
    let mut client = loop {
        match ExternalProcessorClient::connect(format!("http://{addr}")).await {
            Ok(client) => break client,
            Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
        }
    };
    let messages: Vec<ProcessingRequest> = parts.into_iter().enumerate().map(|(i, part)| {
        let mut msg = ProcessingRequest::default();
        msg.request = Some(part);
        msg.observability_mode = shadow;
        if i == 0 {
            let mut address = Value::default();
            address.kind = Some(Kind::StringValue("10.0.0.9:4000".into()));
            let mut attributes = Struct::default();
            attributes.fields.insert("source.address".into(), address);
            msg.attributes.insert("envoy.filters.http.ext_proc".into(), attributes);
        }
        msg
    }).collect();
    let replies = client.process(tokio_stream::iter(messages)).await.unwrap().into_inner();
    // The reply stream ends once the processor is done with the request.
    let replies = tokio::time::timeout(Duration::from_secs(5), replies.collect::<Result<Vec<_>, _>>()).await.unwrap();
    (replies.unwrap(), ember.stats().events, recorder)
}

fn headers(end: bool, pairs: &[(&str, &str)]) -> HttpHeaders {
    let mut map = HeaderMap::default();
    for (key, value) in pairs {
        let mut header = HeaderValue::default();
        header.key = key.to_string();
        header.raw_value = value.as_bytes().to_vec();
        map.headers.push(header);
    }
    let mut out = HttpHeaders::default();
    out.headers = Some(map);
    out.end_of_stream = end;
    out
}

fn request(end: bool, method: &str, path: &str) -> Part {
    Part::RequestHeaders(headers(end, &[
        (":method", method), (":path", path), (":authority", "hooks.test"), (":scheme", "https"),
        ("authorization", "Bearer secret-token"), ("content-type", "application/json"),
        ("x-forwarded-for", "192.0.2.7, 10.0.0.9"),
    ]))
}

fn response(end: bool, status: &str) -> Part {
    Part::ResponseHeaders(headers(end, &[(":status", status), ("content-length", "42")]))
}

fn body(data: &str, end: bool) -> HttpBody {
    let mut out = HttpBody::default();
    out.body = data.as_bytes().to_vec();
    out.end_of_stream = end;
    out
}

#[tokio::test]
async fn a_stream_is_one_event() {
    let (replies, events, recorded) = play("/run/{workspace}/{*flow},/run/{workspace}/cdrCreated", true, vec![
        request(false, "POST", "/run/bywatt/cdrCreated?a=q%20v"),
        Part::RequestBody(body(r#"{"cdrId":"#, false)),
        Part::RequestBody(body(r#""A1"}"#, true)),
        response(false, "201"),
        Part::ResponseBody(body("abc", false)),
        Part::ResponseBody(body("defg", true)),
    ]).await;
    assert!(replies.is_empty(), "shadow mode takes no replies");
    assert_eq!(events, 1);
    for text in ["POST /run/{workspace}/cdrCreated", r#"{"cdrId":"A1"}"#, "bywatt", "q v", "hooks.test", "192.0.2.7"] {
        assert!(recorded.holds(text), "{text}");
    }
    assert!(recorded.response("201", "7"));
    assert!(!recorded.holds("secret-token"));
    assert!(!recorded.holds(":authority"));
}

#[tokio::test]
async fn only_named_routes_are_captured() {
    for (routes, captured) in [("/hook", 0), ("", 1)] {
        let (_, events, recorded) = play(routes, true, vec![request(true, "GET", "/other"), response(true, "200")]).await;
        assert_eq!(events, captured, "{routes:?}");
        assert_eq!(recorded.holds("GET /other"), captured == 1);
    }
}

#[tokio::test]
async fn unfinished_streams() {
    let start = || vec![request(true, "GET", "/a")];
    let with = |more: Vec<Part>| start().into_iter().chain(more).collect::<Vec<_>>();
    // The client left before a response.
    assert_eq!(play("", true, start()).await.1, 0);
    // Bodies not sent to the processor: the declared length.
    let (_, events, recorded) = play("", true, with(vec![response(false, "200")])).await;
    assert!(events == 1 && recorded.response("200", "42"));
    // Cut off half-way: what passed.
    let (_, events, recorded) = play("", true, with(vec![response(false, "200"), Part::ResponseBody(body("abc", false))])).await;
    assert!(events == 1 && recorded.response("200", "3"));
    // A response to HEAD describes a body it does not have.
    let (_, events, recorded) = play("", true, vec![request(true, "HEAD", "/a"), response(true, "200")]).await;
    assert!(events == 1 && recorded.response("200", "0"));
    // An upgraded connection's bytes are no response.
    let upgrade = vec![response(false, "101"), Part::ResponseBody(body("frame", false))];
    let (_, events, recorded) = play("", true, with(upgrade)).await;
    assert!(events == 1 && recorded.response("101", "0"));
}

#[tokio::test]
async fn bodies_are_kept_up_to_the_limit() {
    let chunk = "x".repeat(50_000);
    let mut parts = vec![request(false, "POST", "/a")];
    parts.extend((0..4).map(|i| Part::RequestBody(body(&chunk, i == 3))));
    parts.push(response(true, "204"));
    let (_, events, recorded) = play("", true, parts).await;
    assert_eq!(events, 1);
    assert_eq!(recorded.0.lock().unwrap().iter().filter(|b| **b == b'x').count() / 1000, 65);
}

#[tokio::test]
async fn envoy_is_let_through_outside_shadow_mode() {
    let (replies, events, _) = play("/other", false, vec![
        request(false, "POST", "/a"),
        Part::RequestBody(body("{}", true)),
        response(false, "200"),
        Part::ResponseBody(body("ok", true)),
    ]).await;
    let kinds: Vec<_> = replies.into_iter().map(|r| r.response.unwrap()).collect();
    assert!(matches!(kinds[..], [Reply::RequestHeaders(_), Reply::RequestBody(_), Reply::ResponseHeaders(_), Reply::ResponseBody(_)]));
    assert_eq!(events, 0);
}

#[test]
fn invalid_routes_are_errors() {
    for routes in ["orders", "/a/{id", "/a/{x},/a/{y}"] {
        assert!(Routes::parse(routes).is_err(), "{routes}");
    }
}

const TRACE: [u8; 16] = [0xaa; 16];
const SERVER: [u8; 8] = [0xb1; 8];

/// The spans Envoy exports for a request: its call to this processor, the upstream call and the server span.
fn envoy_spans(request_id: &str) -> Vec<Span> {
    let span = |id: u8, kind: SpanKind, name: &str| Span {
        trace_id: TRACE.into(), span_id: vec![id; 8], parent_span_id: SERVER.into(), kind: kind as i32,
        name: name.into(), ..Default::default()
    };
    let mut server = span(0xb1, SpanKind::Server, "ingress");
    server.parent_span_id = vec![0xcc; 8];
    let value = AnyValue { value: Some(any_value::Value::StringValue(request_id.into())) };
    server.attributes.push(KeyValue { key: "guid:x-request-id".into(), value: Some(value), ..Default::default() });
    let own = span(0xb2, SpanKind::Client, "async envoy.service.ext_proc.v3.ExternalProcessor.Process egress");
    vec![span(0xb3, SpanKind::Client, "router windmill egress"), server, own]
}

struct Joining {
    ember: ember::Client,
    spans: Spans,
    recorder: Recorder,
}

impl Joining {
    /// With `receiving`, Envoy sent spans before.
    async fn new(receiving: bool) -> Joining {
        let recorder = Recorder::default();
        let ember = ember::Client::new(ember::Config::new("test").recorder(recorder.clone())).unwrap();
        let joining = Joining { spans: Spans::new(ember.clone()), ember, recorder };
        if receiving {
            joining.export(vec![]).await;
        }
        joining
    }

    async fn export(&self, spans: Vec<Span>) {
        let scope_spans = vec![ScopeSpans { spans, ..Default::default() }];
        let resource_spans = vec![ResourceSpans { scope_spans, ..Default::default() }];
        self.spans.export(tonic::Request::new(ExportTraceServiceRequest { resource_spans })).await.unwrap();
    }

    fn finish(&self, traceparent: &str, request_id: &str, route: Option<&str>) {
        let exchange = self.ember.begin(ember::RequestHead {
            method: "POST", path: "/hook", query: None, authority: None, headers: std::iter::empty(), peer: None, route,
            body: false,
        });
        self.spans.finish(Key::new(traceparent, request_id), Finished { exchange, status: 201, size: 0 });
    }

    /// Events and trace exports queued, and whether an event names the server span.
    fn sent(&self) -> (u64, u64, bool) {
        let stats = self.ember.stats();
        (stats.events, stats.traces, self.recorder.holds("b1b1b1b1b1b1b1b1") && self.recorder.holds(&"aa".repeat(16)))
    }
}

fn traceparent(sampled: bool) -> String {
    format!("00-{}-b2b2b2b2b2b2b2b2-0{}", "aa".repeat(16), u8::from(sampled))
}

#[tokio::test(start_paused = true)]
async fn an_event_waits_for_its_span() {
    let j = Joining::new(true).await;
    j.finish(&traceparent(true), "r1", Some("/hook"));
    assert_eq!(j.sent(), (0, 0, false));
    // Another request's spans, such as another service's, are neither joined nor sent.
    j.export(envoy_spans("r2")).await;
    assert_eq!(j.sent(), (0, 0, false));
    j.export(envoy_spans("r1")).await;
    assert_eq!(j.sent(), (1, 1, true));
    tokio::time::sleep(WAIT * 2).await;
    assert_eq!(j.sent(), (1, 1, true));
}

#[tokio::test(start_paused = true)]
async fn a_span_may_arrive_first() {
    let j = Joining::new(false).await;
    j.export(envoy_spans("r1")).await;
    assert_eq!(j.sent(), (0, 0, false));
    j.finish(&traceparent(true), "r1", Some("/hook"));
    assert_eq!(j.sent(), (1, 1, true));
}

#[tokio::test(start_paused = true)]
async fn an_event_without_a_span_is_sent_after_the_wait() {
    let j = Joining::new(true).await;
    j.finish(&traceparent(true), "r1", Some("/hook"));
    j.finish(&traceparent(true), "r1", Some("/hook"));
    tokio::time::sleep(WAIT + Duration::from_secs(1)).await;
    assert_eq!(j.sent(), (2, 0, false));
}

#[tokio::test(start_paused = true)]
async fn events_no_span_can_follow_do_not_wait() {
    // Envoy never sent spans.
    let j = Joining::new(false).await;
    j.finish(&traceparent(true), "r1", Some("/hook"));
    assert_eq!(j.sent().0, 1);
    let j = Joining::new(true).await;
    j.finish(&traceparent(false), "r1", Some("/hook"));
    j.finish("", "r1", Some("/hook"));
    j.finish(&traceparent(true), "r1", None);
    assert_eq!(j.sent().0, 3);
}

#[tokio::test(start_paused = true)]
async fn waiting_events_are_bounded_and_released() {
    let j = Joining::new(true).await;
    for i in 0..600 {
        j.finish(&traceparent(true), &format!("r{i}"), Some("/hook"));
    }
    assert_eq!(j.sent().0, 600 - 512);
    j.spans.release();
    assert_eq!(j.sent().0, 600);
}
