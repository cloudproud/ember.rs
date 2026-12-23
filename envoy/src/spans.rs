//! Envoy's spans, joined to the requests they belong to. Envoy exports a request's server span up to a few seconds
//! after the request, so a captured event waits here for it, never Envoy. The span is sent only with its event: a
//! gateway also traces requests of other services.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::TraceService;
use opentelemetry_proto::tonic::collector::trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse};
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::span::SpanKind;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
use tokio::time::Instant;
use tonic::{Request, Response, Status};

/// How long an event and a span wait for each other. Envoy exports every 5 s.
pub const WAIT: Duration = Duration::from_secs(10);
/// Events that wait at most, each with a body of up to 64 KiB; more are sent without their span.
const MAX_EVENTS: usize = 512;
/// Spans that wait at most, per kind; more are dropped.
const MAX_SPANS: usize = 4096;

/// What an event and its server span share: the trace id, and the request id Envoy gave both.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Key {
    trace_id: [u8; 16],
    request_id: String,
}

impl Key {
    /// `traceparent` is that of Envoy's call to this processor: its trace is the request's, its span is the call
    /// itself. `None` when Envoy does not trace the request.
    pub fn new(traceparent: &str, request_id: &str) -> Option<Key> {
        let mut fields = traceparent.split('-').skip(1);
        let (trace, _, flags) = (fields.next()?, fields.next()?, fields.next()?);
        let sampled = u8::from_str_radix(flags, 16).ok()? & 1 == 1;
        let trace_id = u128::from_str_radix(trace, 16).ok().filter(|t| *t != 0 && trace.len() == 32)?;
        (sampled && !request_id.is_empty())
            .then(|| Key { trace_id: trace_id.to_be_bytes(), request_id: request_id.to_owned() })
    }
}

/// A request that finished, not yet queued.
pub struct Finished {
    pub exchange: ember::Exchange,
    pub status: u16,
    pub size: u64,
}

impl Finished {
    pub fn send(self) {
        self.exchange.finish(self.status, self.size);
    }
}

/// A server span and where it came from.
struct Server {
    at: Instant,
    span: Span,
    resource: Option<Resource>,
    scope: Option<InstrumentationScope>,
}

/// A trace id and a span id.
type SpanKey = (Vec<u8>, Vec<u8>);

#[derive(Default)]
struct Waiting {
    /// Counts the events, to tell those of one key apart.
    next: u64,
    /// Requests may share a key when the client chose both ids.
    events: HashMap<Key, Vec<(u64, Finished)>>,
    held: usize,
    servers: HashMap<Key, Server>,
    /// Envoy's upstream spans by trace and parent span id. They end, and arrive, before their server span.
    upstream: HashMap<SpanKey, (Instant, Vec<Span>)>,
}

#[derive(Clone)]
pub struct Spans {
    ember: ember::Client,
    /// Envoy sent spans before: only then does waiting make sense.
    receiving: Arc<AtomicBool>,
    waiting: Arc<Mutex<Waiting>>,
}

impl Spans {
    pub fn new(ember: ember::Client) -> Spans {
        Spans { ember, receiving: Default::default(), waiting: Default::default() }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues the event with its server span: now when the span is here, else once it arrives or [`WAIT`] passed.
    pub fn finish(&self, key: Option<Key>, done: Finished) {
        // Ember learns no trace without a route.
        let Some(key) = key.filter(|_| self.receiving.load(Ordering::Relaxed) && done.exchange.route().is_some())
        else {
            return done.send();
        };
        let mut waiting = self.lock();
        if let Some(server) = waiting.servers.remove(&key) {
            let upstream = waiting.take_upstream(&server.span);
            drop(waiting);
            return self.join(done, server, upstream);
        }
        if waiting.held >= MAX_EVENTS {
            drop(waiting);
            return done.send();
        }
        let id = waiting.next;
        waiting.next += 1;
        waiting.held += 1;
        waiting.events.entry(key.clone()).or_default().push((id, done));
        drop(waiting);
        let spans = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(WAIT).await;
            let done = spans.lock().take_event(&key, |i| i == id);
            if let Some(done) = done {
                done.send();
            }
        });
    }

    /// Queues every waiting event without its span, for shutdown.
    pub fn release(&self) {
        let mut waiting = self.lock();
        waiting.held = 0;
        for (_, done) in std::mem::take(&mut waiting.events).into_values().flatten() {
            done.send();
        }
    }

    fn receive(&self, export: ExportTraceServiceRequest) {
        self.receiving.store(true, Ordering::Relaxed);
        let now = Instant::now();
        let mut joined = Vec::new();
        let mut waiting = self.lock();
        waiting.servers.retain(|_, s| now - s.at < WAIT);
        waiting.upstream.retain(|_, (at, _)| now - *at < WAIT);
        for group in export.resource_spans {
            for scope in group.scope_spans {
                let mut servers = Vec::new();
                for span in scope.spans {
                    match span.kind() {
                        SpanKind::Server => servers.push(span),
                        // Envoy's calls to its own helpers, this processor included, are no work of the service.
                        SpanKind::Client if !span.name.starts_with("async ") => waiting.keep_upstream(now, span),
                        _ => {}
                    }
                }
                for span in servers {
                    let Some(key) = server_key(&span) else { continue };
                    let server = Server { at: now, span, resource: group.resource.clone(), scope: scope.scope.clone() };
                    if let Some(done) = waiting.take_event(&key, |_| true) {
                        let upstream = waiting.take_upstream(&server.span);
                        joined.push((done, server, upstream));
                    } else if waiting.servers.len() < MAX_SPANS {
                        waiting.servers.insert(key, server);
                    }
                }
            }
        }
        drop(waiting);
        for (done, server, upstream) in joined {
            self.join(done, server, upstream);
        }
    }

    /// Queues the event under its server span's ids, and the span under the event's route.
    fn join(&self, mut done: Finished, server: Server, upstream: Vec<Span>) {
        let Server { mut span, resource, scope, .. } = server;
        if let (Ok(trace), Ok(id)) = (span.trace_id.as_slice().try_into(), span.span_id.as_slice().try_into()) {
            done.exchange.set_span(trace, id);
        }
        if let Some(route) = done.exchange.route() {
            span.attributes.retain(|a| a.key != "http.route");
            let value = AnyValue { value: Some(any_value::Value::StringValue(route.to_owned())) };
            span.attributes.push(KeyValue { key: "http.route".into(), value: Some(value), ..Default::default() });
        }
        done.send();
        let spans = std::iter::once(span).chain(upstream).collect();
        let scope_spans = vec![ScopeSpans { scope, spans, ..Default::default() }];
        self.ember.export_spans(ResourceSpans { resource, scope_spans, ..Default::default() });
    }
}

impl Waiting {
    fn take_event(&mut self, key: &Key, which: impl Fn(u64) -> bool) -> Option<Finished> {
        let events = self.events.get_mut(key)?;
        let at = events.iter().position(|(id, _)| which(*id))?;
        let (_, done) = events.remove(at);
        if events.is_empty() {
            self.events.remove(key);
        }
        self.held -= 1;
        Some(done)
    }

    fn keep_upstream(&mut self, now: Instant, span: Span) {
        let full = self.upstream.len() >= MAX_SPANS;
        match self.upstream.entry((span.trace_id.clone(), span.parent_span_id.clone())) {
            // One per attempt; Envoy retries a few times at most.
            Entry::Occupied(mut e) if e.get().1.len() < 16 => e.get_mut().1.push(span),
            Entry::Vacant(e) if !full => {
                e.insert((now, vec![span]));
            }
            _ => {}
        }
    }

    fn take_upstream(&mut self, server: &Span) -> Vec<Span> {
        self.upstream.remove(&(server.trace_id.clone(), server.span_id.clone())).map(|(_, s)| s).unwrap_or_default()
    }
}

fn server_key(span: &Span) -> Option<Key> {
    let id = span.attributes.iter().find(|a| a.key == "guid:x-request-id")?.value.as_ref()?.value.as_ref()?;
    let any_value::Value::StringValue(id) = id else { return None };
    let trace_id = span.trace_id.as_slice().try_into().ok()?;
    (span.span_id.len() == 8 && !id.is_empty()).then(|| Key { trace_id, request_id: id.clone() })
}

#[tonic::async_trait]
impl TraceService for Spans {
    async fn export(
        &self,
        req: Request<ExportTraceServiceRequest>,
    ) -> Result<Response<ExportTraceServiceResponse>, Status> {
        self.receive(req.into_inner());
        Ok(Response::new(ExportTraceServiceResponse::default()))
    }
}
