//! Envoy's external processing service. Envoy opens one stream per request and sends the parts of the request and
//! its response as they pass; the stream becomes one captured event.

use std::net::SocketAddr;
use std::sync::Once;

use envoy_types::pb::envoy::config::core::v3::HeaderMap;
use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::ExternalProcessor;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_request::Request as Part;
use envoy_types::pb::envoy::service::ext_proc::v3::processing_response::Response as Reply;
use envoy_types::pb::envoy::service::ext_proc::v3::{HttpHeaders, ProcessingRequest, ProcessingResponse};
use envoy_types::pb::google::protobuf::value::Kind;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use crate::spans::{Finished, Key, Spans};

/// The path templates to capture, in axum's syntax. Without any, every request is captured under its path.
#[derive(Clone, Default)]
pub struct Routes(Option<matchit::Router<String>>);

impl Routes {
    pub fn parse(list: &str) -> Result<Routes, String> {
        let mut router = None;
        for route in list.split(',').map(str::trim).filter(|r| !r.is_empty()) {
            if !route.starts_with('/') {
                return Err(format!("{route}: a route starts with /"));
            }
            let router = router.get_or_insert_with(matchit::Router::new);
            router.insert(route, route.to_owned()).map_err(|e| format!("{route}: {e}"))?;
        }
        Ok(Routes(router))
    }

    /// Whether to capture `path`, and under which template.
    fn find(&self, path: &str) -> Option<Option<&str>> {
        match &self.0 {
            None => Some(None),
            Some(router) => router.at(path).ok().map(|m| Some(m.value.as_str())),
        }
    }
}

#[derive(Clone)]
pub struct Processor {
    pub ember: ember::Client,
    pub routes: Routes,
    pub spans: Spans,
}

#[tonic::async_trait]
impl ExternalProcessor for Processor {
    type ProcessStream = ReceiverStream<Result<ProcessingResponse, Status>>;

    async fn process(&self, req: Request<Streaming<ProcessingRequest>>) -> Result<Response<Self::ProcessStream>, Status> {
        let traceparent = req.metadata().get("traceparent").and_then(|v| v.to_str().ok()).map(str::to_owned);
        let mut parts = req.into_inner();
        let (replies, stream) = mpsc::channel(1);
        let processor = self.clone();
        tokio::spawn(async move {
            let mut exchange = Exchange { traceparent, ..Default::default() };
            // Envoy resets the stream when the client goes away; what was captured until then still counts.
            while let Ok(Some(msg)) = parts.message().await {
                let reply = (!msg.observability_mode).then(|| proceed(&msg)).flatten();
                exchange.part(&processor, msg);
                if let Some(reply) = reply
                    && replies.send(Ok(reply)).await.is_err()
                {
                    break;
                }
            }
            exchange.finish(&processor);
        });
        Ok(Response::new(ReceiverStream::new(stream)))
    }
}

/// The reply that lets a part pass unchanged. Outside shadow mode Envoy holds the request until it gets one.
fn proceed(msg: &ProcessingRequest) -> Option<ProcessingResponse> {
    static WARN: Once = Once::new();
    WARN.call_once(|| tracing::warn!("Envoy waits for this processor: enable shadow mode (observability_mode)"));
    let mut reply = ProcessingResponse::default();
    reply.response = Some(match msg.request.as_ref()? {
        Part::RequestHeaders(_) => Reply::RequestHeaders(Default::default()),
        Part::ResponseHeaders(_) => Reply::ResponseHeaders(Default::default()),
        Part::RequestBody(_) => Reply::RequestBody(Default::default()),
        Part::ResponseBody(_) => Reply::ResponseBody(Default::default()),
        Part::RequestTrailers(_) => Reply::RequestTrailers(Default::default()),
        Part::ResponseTrailers(_) => Reply::ResponseTrailers(Default::default()),
        _ => return None,
    });
    Some(reply)
}

/// One request and its response.
#[derive(Default)]
struct Exchange {
    /// Of Envoy's call to this processor, when Envoy traces.
    traceparent: Option<String>,
    /// Finds the request's server span.
    key: Option<Key>,
    /// Taken once the event is queued; empty when the request is not captured.
    request: Option<ember::Exchange>,
    /// Known once the response started.
    status: Option<u16>,
    /// The response body seen so far, or its declared length until the first part of it arrives.
    size: u64,
    counting: bool,
}

impl Exchange {
    fn part(&mut self, processor: &Processor, msg: ProcessingRequest) {
        let peer = peer(&msg);
        match msg.request {
            Some(Part::RequestHeaders(h)) => {
                self.request = begin(processor, &h, peer);
                self.key = self.traceparent.as_deref().zip(h.headers.as_ref().and_then(|h| text(h, "x-request-id")))
                    .and_then(|(traceparent, id)| Key::new(traceparent, id));
            }
            Some(Part::RequestBody(b)) => {
                if let Some(request) = &self.request {
                    request.body(&b.body);
                }
            }
            Some(Part::ResponseHeaders(h)) => {
                let headers = h.headers.unwrap_or_default();
                self.status = text(&headers, ":status").and_then(|s| s.parse().ok());
                // A switched protocol's bytes are no response body.
                if h.end_of_stream || self.status == Some(101) {
                    return self.finish(processor);
                }
                self.size = text(&headers, "content-length").and_then(|s| s.parse().ok()).unwrap_or(0);
            }
            Some(Part::ResponseBody(b)) => {
                if !std::mem::replace(&mut self.counting, true) {
                    self.size = 0;
                }
                self.size += b.body.len() as u64;
                if b.end_of_stream {
                    self.finish(processor);
                }
            }
            _ => {}
        }
    }

    /// Queues the event, once. A request that got no response produces none, as in the SDK.
    fn finish(&mut self, processor: &Processor) {
        if let (Some(exchange), Some(status)) = (self.request.take(), self.status) {
            processor.spans.finish(self.key.take(), Finished { exchange, status, size: self.size });
        }
    }
}

fn begin(processor: &Processor, h: &HttpHeaders, peer: Option<SocketAddr>) -> Option<ember::Exchange> {
    let headers = h.headers.as_ref()?;
    let (method, target) = (text(headers, ":method")?, text(headers, ":path")?);
    let (path, query) = target.split_once('?').map_or((target, None), |(p, q)| (p, Some(q)));
    let route = processor.routes.find(path)?;
    Some(processor.ember.begin(ember::RequestHead {
        method,
        path,
        query,
        authority: text(headers, ":authority"),
        headers: pairs(headers).filter(|(name, _)| !name.starts_with(':')),
        peer,
        route,
        body: !h.end_of_stream,
    }))
}

/// Envoy fills `raw_value`; `value` is its older form.
fn pairs(headers: &HeaderMap) -> impl Iterator<Item = (&str, &[u8])> {
    headers.headers.iter().map(|h| {
        (h.key.as_str(), if h.raw_value.is_empty() { h.value.as_bytes() } else { h.raw_value.as_slice() })
    })
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    pairs(headers).find(|(n, _)| *n == name).and_then(|(_, v)| std::str::from_utf8(v).ok())
}

/// The `source.address` attribute, which Envoy sends when its configuration asks for it.
fn peer(msg: &ProcessingRequest) -> Option<SocketAddr> {
    match msg.attributes.values().find_map(|a| a.fields.get("source.address"))?.kind.as_ref()? {
        Kind::StringValue(address) => address.parse().ok(),
        _ => None,
    }
}
