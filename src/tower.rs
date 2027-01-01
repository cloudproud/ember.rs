//! Tower middleware: request capture for axum, hyper and other tower-based HTTP servers.
//!
//! [`Layer`] captures every request passing through it as an `Event` and queues it. It never blocks, alters or
//! fails a request, apart from propagating the request id: `X-Request-Id` is taken from the request (or generated)
//! and set on both the request the inner service sees and the response. Bodies with a declared `Content-Length`
//! are read up to the capture limit before the inner service runs and replayed to it; other bodies are tapped as
//! the inner service reads them. The event is queued when the response body is complete or dropped.
//!
//! With the `axum` feature, add it with `Router::layer`: the route template (`MatchedPath`) becomes the event's
//! operation, and serving with `into_make_service_with_connect_info::<SocketAddr>()` supplies the peer address.
//! Other servers can insert a [`PeerAddr`] extension.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use http::{HeaderValue, Request, Response};
use http_body::{Body, Frame, SizeHint};

use crate::Client;
use crate::http::{Exchange, RequestHead, State, prefetch_len};

/// The peer address of a request's connection, for servers that do not provide axum's `ConnectInfo`. Insert it as
/// a request extension before the Ember layer.
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub SocketAddr);

/// The matched route template, such as `/orders/{id}`, for non-axum routers. Insert it before the Ember
/// layer so access is measured against a route, never a concrete request path. axum's `MatchedPath` wins.
#[derive(Clone, Copy, Debug)]
pub struct MatchedRoute(pub &'static str);

/// A [`tower_layer::Layer`] that captures requests; see the [module docs](self).
#[derive(Clone, Debug)]
pub struct Layer {
    client: Client,
}

impl Layer {
    /// A layer that captures requests through `client`.
    pub fn new(client: Client) -> Layer {
        Layer { client }
    }
}

impl Client {
    /// A tower layer that captures requests through this client.
    pub fn layer(&self) -> Layer {
        Layer::new(self.clone())
    }
}

impl<S> tower_layer::Layer<S> for Layer {
    type Service = Service<S>;

    fn layer(&self, inner: S) -> Service<S> {
        Service { inner, client: self.client.clone() }
    }
}

/// The service [`Layer`] wraps around an inner service.
#[derive(Clone, Debug)]
pub struct Service<S> {
    inner: S,
    client: Client,
}

impl<S, ReqBody, ResBody> tower_service::Service<Request<ReqBody>> for Service<S>
where
    S: tower_service::Service<Request<CaptureBody<ReqBody>>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    ReqBody: Body<Data = Bytes> + Send + 'static,
    ReqBody::Error: Send,
    ResBody: Body,
{
    type Response = Response<ResponseBody<ResBody>>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        // Call the inner service that was polled ready; keep a fresh clone for the next request.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let (mut parts, body) = req.into_parts();
        let has_body = !body.is_end_stream() && body.size_hint().upper() != Some(0);
        let peer = parts.extensions.get::<PeerAddr>().map(|p| p.0);
        #[cfg(feature = "axum")]
        let peer = peer.or_else(|| parts.extensions.get::<axum::extract::ConnectInfo<SocketAddr>>().map(|c| c.0));
        let route = parts.extensions.get::<MatchedRoute>().map(|r| r.0);
        #[cfg(feature = "axum")]
        let route = parts.extensions.get::<axum::extract::MatchedPath>().map(|m| m.as_str()).or(route);
        let (x, set_id) = Exchange::new(
            &self.client,
            RequestHead {
                method: parts.method.as_str(),
                path: parts.uri.path(),
                query: parts.uri.query(),
                authority: parts.uri.authority().map(|a| a.as_str()),
                headers: parts.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())),
                // The map iterates over names in the order they were first added, and hyper adds them as received.
                header_order: true,
                ja4: None,
                peer,
                route,
                body: has_body,
            },
        );
        if let Some(id) = set_id
            && let Ok(v) = HeaderValue::from_str(&id)
        {
            parts.headers.insert("x-request-id", v);
        }
        let response_id = HeaderValue::from_str(x.id()).ok();
        let prefetch = if has_body { prefetch_len(&x) } else { 0 };
        let mut body = CaptureBody {
            inner: Box::pin(body),
            replay: VecDeque::new(),
            error: None,
            ended: false,
            state: has_body.then(|| x.state.clone()),
            limit: x.limit(),
        };
        Box::pin(async move {
            body.prefetch(prefetch).await;
            let (x, result) = x.run(async move { inner.call(Request::from_parts(parts, body)).await }).await;
            match result {
                Ok(resp) => {
                    let (mut head, body) = resp.into_parts();
                    if let Some(id) = response_id {
                        head.headers.insert("x-request-id", id);
                    }
                    let status = head.status.as_u16();
                    let finish = Finish { x: Some(x), status, size: 0 };
                    Ok(Response::from_parts(head, ResponseBody { inner: Box::pin(body), finish }))
                }
                Err(e) => {
                    // The inner service failed without a response.
                    x.complete(500, 0, None);
                    Err(e)
                }
            }
        })
    }
}

/// The request body the inner service reads: the prefetched prefix, then the rest of the original body, tapped
/// up to the capture limit.
pub struct CaptureBody<B: Body> {
    inner: Pin<Box<B>>,
    replay: VecDeque<Bytes>,
    error: Option<B::Error>,
    ended: bool,
    state: Option<Arc<State>>,
    limit: usize,
}

// No field is structurally pinned: the original body is boxed.
impl<B: Body> Unpin for CaptureBody<B> {}

impl<B: Body<Data = Bytes>> CaptureBody<B> {
    /// Reads at least `want` bytes (or to the end) into the replay buffer, tapping them.
    async fn prefetch(&mut self, want: usize) {
        let mut have = 0;
        while have < want && !self.ended && self.error.is_none() {
            match std::future::poll_fn(|cx| self.inner.as_mut().poll_frame(cx)).await {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        have += data.len();
                        if let Some(s) = &self.state {
                            s.tap(&data, self.limit);
                        }
                        self.replay.push_back(data);
                    }
                    // Trailers end the data; the inner service gets none of them, like an HTTP/1 body.
                    Err(_) => self.ended = true,
                },
                Some(Err(e)) => self.error = Some(e),
                None => self.ended = true,
            }
        }
    }
}

impl<B: Body<Data = Bytes>> Body for CaptureBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = &mut *self;
        if let Some(data) = this.replay.pop_front() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(e) = this.error.take() {
            this.ended = true;
            return Poll::Ready(Some(Err(e)));
        }
        if this.ended {
            return Poll::Ready(None);
        }
        let frame = ready!(this.inner.as_mut().poll_frame(cx));
        match &frame {
            Some(Ok(f)) => {
                if let (Some(data), Some(s)) = (f.data_ref(), &this.state) {
                    s.tap(data, this.limit);
                }
            }
            Some(Err(_)) | None => this.ended = true,
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.replay.is_empty() && self.error.is_none() && (self.ended || self.inner.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        let buffered: u64 = self.replay.iter().map(|b| b.len() as u64).sum();
        if self.ended {
            return SizeHint::with_exact(buffered);
        }
        let inner = self.inner.size_hint();
        let mut h = SizeHint::new();
        h.set_lower(inner.lower() + buffered);
        if let Some(u) = inner.upper() {
            h.set_upper(u + buffered);
        }
        h
    }
}

/// Queues the event once, when the response body is complete or dropped.
struct Finish {
    x: Option<Exchange>,
    status: u16,
    size: u64,
}

impl Drop for Finish {
    fn drop(&mut self) {
        if let Some(x) = self.x.take() {
            x.complete(self.status, self.size, None);
        }
    }
}

/// The response body: the inner service's, counted.
pub struct ResponseBody<B> {
    inner: Pin<Box<B>>,
    finish: Finish,
}

impl<B: Body> Body for ResponseBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let this = &mut *self;
        let frame = ready!(crate::http::during_response(this.finish.x.as_ref(), || this.inner.as_mut().poll_frame(cx)));
        let done = match &frame {
            Some(Ok(f)) => {
                if let Some(d) = f.data_ref() {
                    this.finish.size += d.remaining() as u64;
                }
                this.inner.is_end_stream()
            }
            Some(Err(_)) | None => true,
        };
        if done && let Some(x) = this.finish.x.take() {
            x.complete(this.finish.status, this.finish.size, None);
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(all(test, feature = "axum"))]
pub(crate) mod tests {
    use std::io::Write;
    use std::sync::Mutex;

    use axum::body::Body as AxumBody;
    use axum::extract::ConnectInfo;
    use axum::routing::{MethodFilter, any, on};
    use base64::Engine as _;
    use prost::Message;
    use serde_json::Value;
    use tower::ServiceExt as _;

    use super::*;
    use crate::{Actor, Config, pb};

    /// Collects what the client records.
    #[derive(Clone, Default)]
    pub(crate) struct Recorder(Arc<Mutex<Vec<u8>>>);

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
        pub(crate) fn events(&self) -> Vec<pb::Event> {
            let buf = self.0.lock().unwrap();
            let mut rest = buf.as_slice();
            let mut out = Vec::new();
            while !rest.is_empty() {
                out.push(pb::Event::decode_length_delimited(&mut rest).unwrap());
            }
            out
        }
    }

    /// The protojson of a vector's event.
    pub(crate) fn event(v: &Value) -> pb::Event {
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
        let b = |k: &str| v.get(k).and_then(Value::as_bool).unwrap_or(false);
        let pair = |kv: &Value| pb::KeyValue {
            key: kv["key"].as_str().unwrap().into(),
            value: kv["value"].as_str().unwrap().into(),
        };
        let parts = v["parts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                let enc = match p.get("encoding").and_then(Value::as_str) {
                    Some("ENCODING_PAIRS") => pb::Encoding::Pairs,
                    Some("ENCODING_JSON") => pb::Encoding::Json,
                    Some("ENCODING_FORM") => pb::Encoding::Form,
                    Some("ENCODING_MULTIPART") => pb::Encoding::Multipart,
                    Some("ENCODING_MYSQL") => pb::Encoding::Mysql,
                    Some("ENCODING_POSTGRESQL") => pb::Encoding::Postgresql,
                    None | Some("ENCODING_UNSPECIFIED") => pb::Encoding::Unspecified,
                    Some(e) => panic!("encoding {e}"),
                };
                let origin = match p.get("origin").and_then(Value::as_str) {
                    Some("ORIGIN_SERVICE") => pb::Origin::Service,
                    _ => pb::Origin::Client,
                };
                pb::Part {
                    name: p["name"].as_str().unwrap().into(),
                    source_wide: p.get("source_wide").and_then(Value::as_bool).unwrap_or(false),
                    encoding: enc as i32,
                    pairs: p.get("pairs").and_then(Value::as_array).map_or_else(Vec::new, |ps| {
                        ps.iter().map(pair).collect()
                    }),
                    data: p.get("data").and_then(Value::as_str).map_or_else(Vec::new, |d| {
                        base64::engine::general_purpose::STANDARD.decode(d).unwrap()
                    }),
                    truncated: p.get("truncated").and_then(Value::as_bool).unwrap_or(false),
                    size: p.get("size").and_then(Value::as_str).map_or(0, |n| n.parse().unwrap()),
                    origin: origin as i32,
                }
            })
            .collect();
        pb::Event {
            id: s("id"),
            trace_id: s("trace_id"),
            span_id: s("span_id"),
            parent_span_id: s("parent_span_id"),
            trace_sampled: b("trace_sampled"),
            source: s("source"),
            operation: v["operation"].as_array().unwrap().iter().map(pair).collect(),
            unmatched: b("unmatched"),
            parts,
            client_address: s("client_address"),
            principal: s("principal"),
            actor: s("actor"),
            ..Default::default()
        }
    }

    /// A vector's Go ServeMux route as an axum router with ServeMux's own 404 and 405 answers.
    fn router(route: &str, response: &Value) -> axum::Router {
        let not_found = || async { (http::StatusCode::NOT_FOUND, "404 page not found\n") };
        let router = axum::Router::new().fallback(not_found);
        if route.is_empty() {
            return router;
        }
        let (method, path) = match route.split_once(' ') {
            Some((m, p)) => (Some(m), p),
            None => (None, route),
        };
        let path = path.replace("{$}", "").replace("...}", "}").replace("{rest}", "{*rest}");
        let status = response.get("status").and_then(Value::as_u64).unwrap_or(200) as u16;
        let body = response.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
        let handler = move |req: Request<AxumBody>| async move {
            axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap();
            (http::StatusCode::from_u16(status).unwrap(), body)
        };
        let methods = match method {
            Some(m) => on(MethodFilter::try_from(http::Method::from_bytes(m.as_bytes()).unwrap()).unwrap(), handler)
                .fallback(|| async { (http::StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n") }),
            // ServeMux routes without a method take every method, extension methods such as `get` included.
            None => any(handler.clone()).fallback(handler),
        };
        router.route(&path, methods)
    }

    async fn send(app: axum::Router, req: Request<AxumBody>) -> Response<axum::body::Body> {
        let resp = app.oneshot(req).await.unwrap();
        let (head, body) = resp.into_parts();
        let body = axum::body::to_bytes(axum::body::Body::new(body), usize::MAX).await.unwrap();
        Response::from_parts(head, AxumBody::from(body))
    }

    #[tokio::test]
    async fn http_vectors() {
        let vectors: Value = serde_json::from_str(include_str!("../tests/vectors/http.json")).unwrap();
        for v in vectors["vectors"].as_array().unwrap() {
            let name = v["name"].as_str().unwrap();
            let rec = Recorder::default();
            let proxies: Vec<String> = v
                .get("trusted_proxies")
                .and_then(Value::as_array)
                .map_or_else(Vec::new, |a| a.iter().map(|p| p.as_str().unwrap().to_owned()).collect());
            let client = Client::new(
                Config::new("shop")
                    .max_body_bytes(v["max_body_bytes"].as_u64().unwrap() as usize)
                    .trusted_proxies(proxies)
                    .recorder(rec.clone()),
            )
            .unwrap();
            let app = router(v["route"].as_str().unwrap(), v.get("response").unwrap_or(&Value::Null)).layer(client.layer());
            let r = &v["request"];
            let target: http::Uri = r["target"].as_str().unwrap().parse().unwrap();
            let mut req = Request::builder()
                .method(http::Method::from_bytes(r["method"].as_str().unwrap().as_bytes()).unwrap())
                .uri(target.path_and_query().unwrap().as_str())
                .header("host", target.host().unwrap());
            for h in r.get("headers").and_then(Value::as_array).into_iter().flatten() {
                req = req.header(h[0].as_str().unwrap(), h[1].as_str().unwrap());
            }
            let body = r.get("body").and_then(Value::as_str).unwrap_or("").to_owned();
            let mut req = req.body(if body.is_empty() { AxumBody::empty() } else { AxumBody::from(body) }).unwrap();
            let peer = r.get("remote_addr").and_then(Value::as_str).unwrap_or("192.0.2.1:1234");
            req.extensions_mut().insert(ConnectInfo::<SocketAddr>(peer.parse().unwrap()));
            let before = std::time::SystemTime::now();
            let resp = send(app, req).await;
            let mut got = rec.events();
            assert_eq!(got.len(), 1, "{name}");
            let mut got = got.remove(0);
            let ts = before.duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
            assert!((ts..ts + 5_000).contains(&got.ts), "{name}: ts {}", got.ts);
            got.ts = 0;
            // fingerprint.json holds these.
            (got.fingerprint, got.duration_us) = (Vec::new(), 0);
            assert_eq!(got, event(&v["event"]), "{name}");
            assert_eq!(resp.headers()["x-request-id"], got.id.as_str(), "{name}");
        }
    }

    /// The pairs a vector of fingerprint.json expects of an adapter whose events hold the headers, sorted by key.
    pub(crate) fn expected_fingerprint(v: &Value, header_order: bool) -> Vec<pb::KeyValue> {
        let set = |key: &str| v["set"].as_array().is_some_and(|s| s.iter().any(|p| p[0] == key));
        v["fingerprint"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| pb::KeyValue { key: p["key"].as_str().unwrap().into(), value: p["value"].as_str().unwrap().into() })
            .filter(|p| p.key != "http.user_agent" || set("http.user_agent"))
            .filter(|p| p.key != "http.headers" || header_order)
            .collect()
    }

    /// The client a vector of fingerprint.json describes.
    pub(crate) fn fingerprint_client(v: &Value, w: impl Write + Send + 'static) -> Client {
        let proxies = v["trusted_proxies"].as_array().into_iter().flatten().map(|p| p.as_str().unwrap());
        let ja4 = v["ja4_header"].as_str().unwrap_or_default();
        Client::new(Config::new("shop").trusted_proxies(proxies).ja4_header(ja4).recorder(w)).unwrap()
    }

    #[tokio::test]
    async fn fingerprint_vectors() {
        let vectors: Value = serde_json::from_str(include_str!("../tests/vectors/fingerprint.json")).unwrap();
        for v in vectors["vectors"].as_array().unwrap() {
            let rec = Recorder::default();
            let client = fingerprint_client(v, rec.clone());
            let set = v["set"].clone();
            let handler = || async move {
                for pair in set.as_array().into_iter().flatten() {
                    crate::set_fingerprint(pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
                }
            };
            let mut req = Request::get("/");
            for h in v["headers"].as_array().unwrap() {
                req = req.header(h[0].as_str().unwrap(), h[1].as_str().unwrap());
            }
            let peer = PeerAddr("10.0.0.1:1234".parse().unwrap());
            let req = req.extension(peer).body(AxumBody::empty()).unwrap();
            send(axum::Router::new().fallback(handler).layer(client.layer()), req).await;
            let mut got = rec.events().remove(0).fingerprint;
            got.sort_by(|a, b| a.key.cmp(&b.key));
            assert_eq!(got, expected_fingerprint(v, true), "{}", v["name"]);
        }
    }

    #[tokio::test]
    async fn a_request_holds_at_most_32_pairs() {
        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").recorder(rec.clone())).unwrap();
        let handler = || async {
            for i in 0..100 {
                crate::set_fingerprint(&format!("k{i}"), "v");
            }
            crate::set_fingerprint("k0", "last");
            crate::set_fingerprint("k1", &"x".repeat(1025));
        };
        let app = axum::Router::new().fallback(handler).layer(client.layer());
        send(app, Request::get("/").header("host", "shop.test").body(AxumBody::empty()).unwrap()).await;
        let pairs = rec.events().remove(0).fingerprint;
        assert_eq!(pairs.len(), 32);
        let value = |key: &str| pairs.iter().find(|p| p.key == key).unwrap().value.as_str();
        assert_eq!((value("http.headers"), value("k0"), value("k1")), ("host", "last", "v"));
    }

    /// The bytes a client writes, through hyper's connection and parser.
    #[tokio::test]
    async fn header_order_survives_a_connection() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").recorder(rec.clone())).unwrap();
        let app = axum::Router::new().fallback(|| async { "ok" }).layer(client.layer());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        // Enough names for the map to grow its table several times.
        let names: Vec<String> = (0..60).map(|i| format!("N{}-{i}", i * 7919 % 101)).collect();
        for names in [names.clone(), names.into_iter().rev().collect()] {
            let mut request = "GET / HTTP/1.1\r\nAccept: a\r\nHost: shop.test\r\n".to_owned();
            for name in &names {
                request += &format!("{name}: 1\r\n");
            }
            request += "Accept: b\r\nUser-Agent: test\r\nConnection: close\r\n\r\n";
            let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
            stream.write_all(request.as_bytes()).await.unwrap();
            stream.read_to_end(&mut Vec::new()).await.unwrap();
            let order = format!("accept,host,{},user-agent,connection", names.join(",").to_lowercase());
            let ev = rec.events().pop().unwrap();
            assert_eq!(ev.fingerprint, [pb::KeyValue { key: "http.headers".into(), value: order }]);
        }
    }

    #[tokio::test]
    async fn the_duration_ends_with_the_response_body() {
        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").recorder(rec.clone())).unwrap();
        let app = axum::Router::new().fallback(|| async { "ok" }).layer(client.layer());
        let start = std::time::Instant::now();
        let resp = app.oneshot(Request::get("/").body(AxumBody::empty()).unwrap()).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        axum::body::to_bytes(AxumBody::new(resp.into_body()), usize::MAX).await.unwrap();
        let took = rec.events()[0].duration_us;
        assert!((30_000..=start.elapsed().as_micros() as u64).contains(&took), "{took}");
    }

    #[tokio::test]
    async fn request_id_principal_actor_and_prefetch() {
        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").actor(Actor::header("x-api-key")).recorder(rec.clone())).unwrap();
        let app = axum::Router::new()
            .route(
                "/orders/{id}",
                axum::routing::post(|req: Request<AxumBody>| async move {
                    let id = req.headers().get("x-request-id").cloned();
                    crate::set_principal("user-7");
                    // The handler never reads the body: the declared length is prefetched.
                    (http::StatusCode::CREATED, id.map(|v| v.to_str().unwrap().to_owned()).unwrap_or_default())
                }),
            )
            .layer(client.layer());
        let req = Request::post("/orders/42?x=1")
            .header("host", "shop.test")
            .header("x-api-key", "key-1")
            .header("content-type", "application/json")
            .header("content-length", "11")
            .body(AxumBody::from(r#"{"qty": 3}"#.to_owned() + " "))
            .unwrap();
        let resp = send(app, req).await;
        let id = resp.headers()["x-request-id"].to_str().unwrap().to_owned();
        assert_eq!(id.len(), 36);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
        assert_eq!(body, id.as_bytes(), "the handler saw the generated id");
        let ev = rec.events().remove(0);
        assert_eq!(ev.id, id);
        assert_eq!(crate::http::operation_text(&ev), "method=POST route=/orders/{id}");
        assert_eq!(ev.principal, "user-7");
        assert_eq!(ev.actor, "key-1");
        assert_eq!(ev.client_address, "");
        assert_eq!(ev.parts[0].pairs[0].value, "42");
        assert_eq!(ev.parts[3].data, b"{\"qty\": 3} ");
        assert_eq!(ev.parts[4].pairs[1].value, "36");
        assert_eq!(client.stats().events, 1);
    }

    #[tokio::test]
    async fn an_authority_form_target_has_the_root_route() {
        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").recorder(rec.clone())).unwrap();
        let app = axum::Router::new().fallback(|| async { "ok" }).layer(client.layer());
        let req = Request::connect("shop.test:443").body(AxumBody::empty()).unwrap();
        assert_eq!(req.uri().path(), "");
        send(app, req).await;
        assert_eq!(crate::http::operation_text(&rec.events()[0]), "method=CONNECT route=/");
    }

    #[tokio::test]
    async fn a_panic_is_captured_and_continues() {
        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").recorder(rec.clone())).unwrap();
        async fn handler() -> &'static str {
            crate::set_principal("user-7");
            tokio::task::yield_now().await;
            panic!("handler failed")
        }
        let app = axum::Router::new().route("/orders/{id}", axum::routing::get(handler)).layer(client.layer());
        let req = Request::get("/orders/42").body(AxumBody::empty()).unwrap();
        assert!(tokio::spawn(app.oneshot(req)).await.unwrap_err().is_panic());
        let events = rec.events();
        assert_eq!(events.len(), 1);
        assert_eq!(crate::http::operation_text(&events[0]), "method=GET route=/orders/{id}");
        assert_eq!(events[0].principal, "user-7");
        assert_eq!(events[0].parts[4].pairs[0].value, "500");
    }

    #[cfg(feature = "opentelemetry")]
    #[tokio::test]
    async fn server_span_carries_the_matched_route() {
        use opentelemetry::context::FutureExt as _;
        use opentelemetry::trace::TraceContextExt as _;

        use crate::otel::tests::{Spans, routes, server_span};

        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").recorder(rec.clone())).unwrap();
        let app = axum::Router::new()
            .route("/orders/{id}", axum::routing::get(|| async { http::StatusCode::NOT_FOUND }))
            .route("/files/{*rest}", axum::routing::get(|| async { "file" }))
            .layer(client.layer());
        let spans = Spans::default();
        let tracer = spans.tracer();
        for (path, route) in [
            ("/orders/42", Some("/orders/{id}")),
            ("/files/a/b", Some("/files/{rest...}")),
            ("/.env", None),
        ] {
            let cx = server_span(&tracer);
            let req = Request::get(path).body(AxumBody::empty()).unwrap();
            drop(app.clone().oneshot(req).with_context(cx.clone()).await.unwrap());
            cx.span().end();
            let exported = spans.take();
            assert_eq!(exported.len(), 1, "{path}: no second server span");
            assert_eq!(routes(&exported[0]), Vec::from_iter(route), "{path}");
            let ev = rec.events().pop().unwrap();
            assert_eq!(crate::http::operation_text(&ev), format!("method=GET route={}", route.unwrap_or(path)));
            assert_eq!(ev.trace_id, exported[0].span_context.trace_id().to_string());
            assert_eq!(ev.span_id, exported[0].span_context.span_id().to_string());
            assert!(ev.trace_sampled);
        }
    }

    #[cfg(feature = "opentelemetry")]
    #[tokio::test]
    async fn a_remote_span_context_is_not_the_request_span() {
        use opentelemetry::context::FutureExt as _;
        use opentelemetry::trace::{SpanContext, TraceContextExt as _, TraceFlags};

        let rec = Recorder::default();
        let client = Client::new(Config::new("shop").recorder(rec.clone())).unwrap();
        let app = axum::Router::new().layer(client.layer());
        let (trace, span) = (0x4bf92f3577b34da6a3ce929d0e0e4736_u128, 0x00f067aa0ba902b7_u64);
        let caller = SpanContext::new(trace.into(), span.into(), TraceFlags::SAMPLED, true, Default::default());
        let cx = opentelemetry::Context::new().with_remote_span_context(caller);
        let req = Request::get("/")
            .header("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
            .body(AxumBody::empty())
            .unwrap();
        drop(app.oneshot(req).with_context(cx).await.unwrap());
        let ev = rec.events().remove(0);
        assert_eq!((ev.trace_id.as_str(), ev.span_id.as_str()), ("4bf92f3577b34da6a3ce929d0e0e4736", ""));
        assert_eq!(ev.parent_span_id, "00f067aa0ba902b7");
    }
}
