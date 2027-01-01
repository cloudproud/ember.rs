//! actix-web middleware: request capture for actix-web 4 applications.
//!
//! Wrap the application with [`Client::actix`]: `App::new().wrap(ember.actix())`. Every request becomes an
//! `Event` as with the tower layer: the route pattern (`HttpRequest::match_pattern`) is the event's operation, its
//! bound segments the path part, and `X-Request-Id` is taken from the request (or generated) and set on the request
//! and the response. Bodies with a declared `Content-Length` are read up to the capture limit before the handler
//! runs and replayed to it; other bodies are tapped as the handler reads them. The middleware never blocks, alters
//! or fails a request otherwise.

use std::collections::VecDeque;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use actix_http::error::PayloadError;
use actix_web::HttpMessage as _;
use actix_web::body::{BodySize, MessageBody};
use actix_web::dev::{Payload, Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::http::header::{HeaderName, HeaderValue};
use bytes::Bytes;
use futures_core::Stream;

use crate::http::{Exchange, RequestHead, State, prefetch_len};
use crate::{Client, pb};

/// The middleware [`Client::actix`] returns.
#[derive(Clone, Debug)]
pub struct Middleware {
    client: Client,
}

impl Client {
    /// An actix-web middleware that captures requests through this client.
    pub fn actix(&self) -> Middleware {
        Middleware { client: self.clone() }
    }
}

impl<S, B> Transform<S, ServiceRequest> for Middleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<ResponseBody<B>>;
    type Error = actix_web::Error;
    type Transform = MiddlewareService<S>;
    type InitError = ();
    type Future = std::future::Ready<Result<MiddlewareService<S>, ()>>;

    fn new_transform(&self, service: S) -> Self::Future {
        std::future::ready(Ok(MiddlewareService { service: Rc::new(service), client: self.client.clone() }))
    }
}

/// The service [`Middleware`] wraps around the application.
pub struct MiddlewareService<S> {
    service: Rc<S>,
    client: Client,
}

impl<S, B> Service<ServiceRequest> for MiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = actix_web::Error> + 'static,
    B: MessageBody + 'static,
{
    type Response = ServiceResponse<ResponseBody<B>>;
    type Error = actix_web::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, actix_web::Error>>>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        let payload = req.take_payload();
        let route = req.match_pattern();
        let has_body = !matches!(payload, Payload::None)
            && req.headers().get("content-length").is_none_or(|v| v.as_bytes() != b"0");
        let query = req.query_string();
        let (x, set_id) = Exchange::new(
            &self.client,
            RequestHead {
                method: req.method().as_str(),
                path: req.uri().path(),
                query: (!query.is_empty()).then_some(query),
                authority: req.uri().authority().map(|a| a.as_str()),
                headers: req.headers().iter().map(|(n, v)| (n.as_str(), v.as_bytes())),
                // actix-web keeps headers in a hash map.
                header_order: false,
                ja4: None,
                peer: req.peer_addr(),
                route: route.as_deref(),
                body: has_body,
            },
        );
        if let Some(id) = set_id
            && let Ok(v) = HeaderValue::from_str(&id)
        {
            req.headers_mut().insert(HeaderName::from_static("x-request-id"), v);
        }
        let response_id = HeaderValue::from_str(x.id()).ok();
        let prefetch = if has_body { prefetch_len(&x) } else { 0 };
        let mut body = CapturePayload {
            inner: payload,
            replay: VecDeque::new(),
            error: None,
            ended: !has_body,
            state: has_body.then(|| x.state.clone()),
            limit: x.limit(),
        };
        let service = self.service.clone();
        Box::pin(async move {
            body.prefetch(prefetch).await;
            req.set_payload(Payload::Stream { payload: Box::pin(body) });
            let (mut x, result) = x.run(async move { service.call(req).await }).await;
            match result {
                Ok(mut res) => {
                    // Guards and path-rewriting middleware decide the route only while routing.
                    x.set_route(res.request().match_pattern().as_deref());
                    if let Some(id) = response_id {
                        res.headers_mut().insert(HeaderName::from_static("x-request-id"), id);
                    }
                    let status = res.status().as_u16();
                    let params = res
                        .request()
                        .match_info()
                        .iter()
                        .map(|(k, v)| pb::KeyValue { key: k.into(), value: v.into() })
                        .collect();
                    let finish = Finish { x: Some(x), status, size: 0, params: Some(params) };
                    Ok(res.map_body(|_, inner| ResponseBody { inner: Box::pin(inner), finish }))
                }
                Err(e) => {
                    x.complete(e.as_response_error().status_code().as_u16(), 0, None);
                    Err(e)
                }
            }
        })
    }
}

/// The request payload the handler reads: the prefetched prefix, then the rest of the original, tapped up to the
/// capture limit.
struct CapturePayload {
    inner: Payload,
    replay: VecDeque<Bytes>,
    error: Option<PayloadError>,
    ended: bool,
    state: Option<Arc<State>>,
    limit: usize,
}

impl CapturePayload {
    async fn prefetch(&mut self, want: usize) {
        let mut have = 0;
        while have < want && !self.ended && self.error.is_none() {
            match std::future::poll_fn(|cx| Pin::new(&mut self.inner).poll_next(cx)).await {
                Some(Ok(data)) => {
                    have += data.len();
                    if let Some(s) = &self.state {
                        s.tap(&data, self.limit);
                    }
                    self.replay.push_back(data);
                }
                Some(Err(e)) => self.error = Some(e),
                None => self.ended = true,
            }
        }
    }
}

impl Stream for CapturePayload {
    type Item = Result<Bytes, PayloadError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if let Some(data) = this.replay.pop_front() {
            return Poll::Ready(Some(Ok(data)));
        }
        if let Some(e) = this.error.take() {
            this.ended = true;
            return Poll::Ready(Some(Err(e)));
        }
        if this.ended {
            return Poll::Ready(None);
        }
        let item = ready!(Pin::new(&mut this.inner).poll_next(cx));
        match &item {
            Some(Ok(data)) => {
                if let Some(s) = &this.state {
                    s.tap(data, this.limit);
                }
            }
            Some(Err(_)) | None => this.ended = true,
        }
        Poll::Ready(item)
    }
}

/// Queues the event once, when the response body is complete or dropped.
struct Finish {
    x: Option<Exchange>,
    status: u16,
    size: u64,
    params: Option<Vec<pb::KeyValue>>,
}

impl Finish {
    fn done(&mut self) {
        if let Some(x) = self.x.take() {
            x.complete(self.status, self.size, self.params.take());
        }
    }
}

impl Drop for Finish {
    fn drop(&mut self) {
        self.done();
    }
}

/// The response body: the application's, counted.
pub struct ResponseBody<B> {
    inner: Pin<Box<B>>,
    finish: Finish,
}

impl<B: MessageBody> MessageBody for ResponseBody<B> {
    type Error = B::Error;

    fn size(&self) -> BodySize {
        self.inner.size()
    }

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, B::Error>>> {
        let this = &mut *self;
        let item = ready!(crate::http::during_response(this.finish.x.as_ref(), || this.inner.as_mut().poll_next(cx)));
        match &item {
            Some(Ok(data)) => this.finish.size += data.len() as u64,
            Some(Err(_)) | None => this.finish.done(),
        }
        Poll::Ready(item)
    }
}

#[cfg(test)]
mod tests {
    use actix_web::{App, HttpResponse, test, web};
    use prost::Message;

    use crate::Config;

    struct W(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for W {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[actix_rt::test]
    async fn captures_requests() {
        let rec = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let client = crate::Client::new(Config::new("shop").max_body_bytes(4).recorder(W(rec.clone()))).unwrap();
        let app = test::init_service(App::new().wrap(client.actix()).route(
            "/items/{id}",
            web::post().to(|body: web::Bytes| async move {
                crate::set_principal("p-1");
                HttpResponse::Created().body(format!("{}", body.len()))
            }),
        ))
        .await;
        let req = test::TestRequest::post()
            .uri("/items/%41b?q=1")
            .insert_header(("content-type", "application/json"))
            .insert_header(("cookie", "s=secret"))
            .peer_addr("192.0.2.9:4000".parse().unwrap())
            .set_payload("{\"a\":1}")
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 201);
        let id = resp.headers().get("x-request-id").unwrap().to_str().unwrap().to_owned();
        assert_eq!(test::read_body(resp).await, "7");
        let missing = test::TestRequest::get().uri("/nope").to_request();
        assert_eq!(test::call_service(&app, missing).await.status(), 404);

        let buf = rec.lock().unwrap().clone();
        let mut rest = buf.as_slice();
        let ev = crate::pb::Event::decode_length_delimited(&mut rest).unwrap();
        assert_eq!(ev.id, id);
        assert_eq!(crate::http::operation_text(&ev), "method=POST route=/items/{id}");
        assert!(!ev.unmatched);
        assert_eq!(ev.client_address, "192.0.2.9");
        assert_eq!(ev.principal, "p-1");
        assert_eq!((ev.parts[0].pairs[0].key.as_str(), ev.parts[0].pairs[0].value.as_str()), ("id", "Ab"));
        let cookie = ev.parts[2].pairs.iter().find(|p| p.key == "cookie").unwrap();
        assert_eq!(cookie.value, "8");
        assert_eq!((ev.parts[3].data.as_slice(), ev.parts[3].truncated, ev.parts[3].size), (&b"{\"a\""[..], true, 7));
        assert_eq!(ev.parts[4].pairs[1].value, "1");
        let ev = crate::pb::Event::decode_length_delimited(&mut rest).unwrap();
        assert_eq!(crate::http::operation_text(&ev), "method=GET route=/nope");
        assert!(ev.unmatched);
    }

    #[cfg(feature = "axum")]
    #[actix_rt::test]
    async fn fingerprint_vectors() {
        use crate::tower::tests::{expected_fingerprint, fingerprint_client};

        let vectors: serde_json::Value = serde_json::from_str(include_str!("../tests/vectors/fingerprint.json")).unwrap();
        for v in vectors["vectors"].as_array().unwrap() {
            let rec = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            let client = fingerprint_client(v, W(rec.clone()));
            let set = v["set"].clone();
            let handler = move || {
                let set = set.clone();
                async move {
                    for pair in set.as_array().into_iter().flatten() {
                        crate::set_fingerprint(pair[0].as_str().unwrap(), pair[1].as_str().unwrap());
                    }
                    "ok"
                }
            };
            let app = test::init_service(App::new().wrap(client.actix()).route("/", web::get().to(handler))).await;
            let mut req = test::TestRequest::get().uri("/").peer_addr("10.0.0.1:1234".parse().unwrap());
            for h in v["headers"].as_array().unwrap() {
                req = req.append_header((h[0].as_str().unwrap(), h[1].as_str().unwrap()));
            }
            drop(test::call_service(&app, req.to_request()).await);
            let buf = rec.lock().unwrap().clone();
            let ev = crate::pb::Event::decode_length_delimited(buf.as_slice()).unwrap();
            let mut got = ev.fingerprint;
            got.sort_by(|a, b| a.key.cmp(&b.key));
            assert_eq!(got, expected_fingerprint(v, false), "{}", v["name"]);
            assert!(ev.duration_us > 0);
        }
    }

    #[cfg(feature = "opentelemetry")]
    #[actix_rt::test]
    async fn server_span_carries_the_matched_route() {
        use actix_web::dev::Service as _;
        use actix_web::middleware::NormalizePath;
        use opentelemetry::context::FutureExt as _;
        use opentelemetry::trace::TraceContextExt as _;

        use crate::otel::tests::{Spans, routes, server_span};

        let rec = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let client = crate::Client::new(Config::new("shop").recorder(W(rec.clone()))).unwrap();
        let ok = || async { "ok" };
        let app = test::init_service(
            App::new()
                .wrap(NormalizePath::trim())
                .wrap(client.actix())
                .service(web::resource("/items/{name}").guard(actix_web::guard::Get()).to(ok))
                .service(web::resource("/items/{id}").guard(actix_web::guard::Post()).to(ok))
                .service(web::resource(r"/reports/{year:\d{4}}").to(ok)),
        )
        .await;
        let spans = Spans::default();
        let tracer = spans.tracer();
        for (req, operation, route) in [
            (test::TestRequest::get().uri("/items/a"), "method=GET route=/items/{name}", Some("/items/{name}")),
            // The router chose the second resource by its guard.
            (test::TestRequest::post().uri("/items/7"), "method=POST route=/items/{id}", Some("/items/{id}")),
            // The route matches only after the path was normalized.
            (test::TestRequest::get().uri("/reports/2026/"), "method=GET route=/reports/{year}", Some("/reports/{year}")),
            (test::TestRequest::get().uri("/.env"), "method=GET route=/.env", None),
        ] {
            let cx = server_span(&tracer);
            // As opentelemetry-instrumentation-actix-web does: the span is active only while the future is polled.
            let response = app.call(req.to_request()).with_context(cx.clone()).await.unwrap();
            drop(response);
            cx.span().end();
            let exported = spans.take();
            assert_eq!(exported.len(), 1, "{operation}: no second server span");
            // The exporter sends the last value.
            assert_eq!(routes(&exported[0]).last().map(String::as_str), route, "{operation}");
            let buf = std::mem::take(&mut *rec.lock().unwrap());
            let ev = crate::pb::Event::decode_length_delimited(buf.as_slice()).unwrap();
            assert_eq!(crate::http::operation_text(&ev), operation);
            assert_eq!(ev.unmatched, route.is_none());
            assert_eq!(ev.trace_id, exported[0].span_context.trace_id().to_string());
            assert_eq!(ev.span_id, exported[0].span_context.span_id().to_string());
        }
    }
}
