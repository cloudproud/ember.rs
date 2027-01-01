//! The HTTP mapping (docs/contract.md, "HTTP mapping"), independent of the web framework: [`Exchange`] holds what
//! was read from a request before its handler ran and becomes the request's `Event` once the response is complete.
//! The framework adapters (`tower`, `actix`) feed it.

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Instant, SystemTime};

use crate::{Client, Prefix, pb};

/// The activity source (ADR 0002) of the events the adapters capture.
const SOURCE: &str = "http";
/// Caps `Event.actor`; a longer value is cut at a UTF-8 boundary.
const MAX_ACTOR: usize = 256;
/// Bounds of `Event.fingerprint` (docs/contract.md, "Client fingerprint").
const MAX_TRAITS: usize = 32;
const MAX_TRAIT_KEY: usize = 64;
const MAX_TRAIT_VALUE: usize = 1024;
/// Headers that `http.headers` leaves out, by name and by prefix: they change between requests of one client, or a proxy
/// adds them.
const LEFT_OUT: [&str; 12] = [
    "authorization", "b3", "baggage", "cookie", "forwarded", "origin", "range", "referer", "traceparent", "tracestate",
    "true-client-ip", "via",
];
const LEFT_OUT_PREFIXES: [&str; 9] = [":", "cdn-", "cf-", "cloudfront-", "content-", "fastly-", "fly-", "if-", "x-"];

tokio::task_local! {
    static REQUEST: Arc<State>;
}

pub(crate) fn current_access() -> Option<crate::Access> {
    REQUEST.try_with(|s| s.access.access()).ok().flatten()
}

/// Queries can run while streaming the response, after the handler future returned.
pub(crate) fn during_response<T>(exchange: Option<&Exchange>, poll: impl FnOnce() -> T) -> T {
    match exchange {
        Some(x) => REQUEST.sync_scope(x.state.clone(), poll),
        None => poll(),
    }
}

/// Records the principal (user id, service account) the service authenticated for the current request. The
/// request's event carries it and reports carry its keyed hash, so findings of one principal can be correlated.
/// Call it from handlers or middleware inside the Ember middleware, in the request's task; the last call wins.
/// Elsewhere it does nothing.
pub fn set_principal(principal: impl Into<String>) {
    let _ = REQUEST.try_with(|s| *lock(&s.principal) = Some(principal.into()));
}

/// Records the value of the service's actor key for the current request, such as a token claim read while
/// authenticating. It replaces what [`Config::actor`](crate::Config::actor) reads. The event carries the raw value;
/// the platform keeps only its keyed hash. Call it in the request's task; the last call wins. Elsewhere it does
/// nothing.
pub fn set_actor(actor: impl Into<String>) {
    let _ = REQUEST.try_with(|s| *lock(&s.actor) = Some(actor.into()));
}

/// Adds a pair to what the current request's event says of the client's software (docs/contract.md, "Client
/// fingerprint"), such as `app.version`, or replaces one the SDK sends. The platform groups requests by the keyed hash of
/// each value and reads the key. Never name a person or a session: many clients share a fingerprint. A key is 1-64 of
/// `[a-z0-9._-]` and not `caller`, a value 1-1024 bytes; another pair is dropped, and so are those beyond 32. Call it in
/// the request's task; the last call of a key wins. Elsewhere it does nothing.
pub fn set_fingerprint(key: &str, value: &str) {
    let _ = REQUEST.try_with(|s| s.set_fingerprint(key, value));
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The actor key of a service ([`Config::actor`](crate::Config::actor)): what each request's event carries as its
/// actor (at most 256 bytes), so that the platform can tie together the requests of one actor by its keyed hash.
#[derive(Clone, Default)]
pub struct Actor(ActorKind);

#[derive(Clone, Default)]
enum ActorKind {
    #[default]
    None,
    ClientAddress,
    Header(String),
    Cookie(String),
    Func(ActorFn),
}

type ActorFn = Arc<dyn Fn(&RequestInfo<'_>) -> Option<String> + Send + Sync>;

#[allow(non_upper_case_globals)]
impl Actor {
    /// No actor.
    pub const None: Actor = Actor(ActorKind::None);

    /// The request's client address (see [`Config::trusted_proxies`](crate::Config::trusted_proxies)).
    pub fn client_address() -> Actor {
        Actor(ActorKind::ClientAddress)
    }

    /// The first value of the request header `name`, read as received: credential masking applies to the event's
    /// header part only, and only an identity key ([`Config::identity_key`](crate::Config::identity_key)) keeps the
    /// value out of the sealed event. Set one when the header holds a credential.
    pub fn header(name: impl Into<String>) -> Actor {
        Actor(ActorKind::Header(name.into().to_ascii_lowercase()))
    }

    /// The value of the request cookie `name`, as received: set an identity key
    /// ([`Config::identity_key`](crate::Config::identity_key)) when it holds a credential, such as a session id.
    pub fn cookie(name: impl Into<String>) -> Actor {
        Actor(ActorKind::Cookie(name.into()))
    }

    /// What `f` returns for the request, called after the handler returned unless the handler called
    /// [`set_actor`]. It must not block.
    pub fn func(f: impl Fn(&RequestInfo<'_>) -> Option<String> + Send + Sync + 'static) -> Actor {
        Actor(ActorKind::Func(Arc::new(f)))
    }

    pub(crate) fn valid(&self) -> bool {
        match &self.0 {
            ActorKind::Header(n) | ActorKind::Cookie(n) => !n.is_empty(),
            _ => true,
        }
    }
}

impl fmt::Debug for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            ActorKind::None => f.write_str("Actor::None"),
            ActorKind::ClientAddress => f.write_str("Actor::client_address()"),
            ActorKind::Header(n) => write!(f, "Actor::header({n:?})"),
            ActorKind::Cookie(n) => write!(f, "Actor::cookie({n:?})"),
            ActorKind::Func(_) => f.write_str("Actor::func(..)"),
        }
    }
}

/// A view of a request for [`Actor::func`]: its head as received.
pub struct RequestInfo<'a> {
    x: &'a Exchange,
}

impl RequestInfo<'_> {
    /// The method, uppercased.
    pub fn method(&self) -> &str {
        &self.x.method
    }

    /// The path, percent-decoded.
    pub fn path(&self) -> &str {
        &self.x.path
    }

    /// The matched route template, if the framework reports one.
    pub fn route(&self) -> Option<&str> {
        self.x.route.as_deref()
    }

    /// The first value of the header `name`, as received.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.x.raw_header(name)
    }

    /// The value of the cookie `name`.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.x.cookie(name)
    }

    /// The client address, empty when unknown.
    pub fn client_address(&self) -> &str {
        &self.x.client_address
    }
}

/// What the request's task records while the handler runs, and the body prefix the adapters tap.
pub(crate) struct State {
    access: crate::access::Scope,
    principal: Mutex<Option<String>>,
    actor: Mutex<Option<String>>,
    fingerprint: Mutex<Vec<pb::KeyValue>>,
    body: Mutex<Tap>,
}

#[derive(Default)]
struct Tap {
    /// Up to the capture limit plus one byte.
    prefix: Vec<u8>,
    /// Every byte read, the prefix included.
    total: u64,
}

/// A request in flight, from before its handler ran until its response is complete.
///
/// The middleware makes these itself. Start one with [`Client::begin`] to capture requests seen outside a web
/// framework, such as those a gateway reports. Dropping it captures nothing.
pub struct Exchange {
    client: Client,
    pub(crate) state: Arc<State>,
    start: SystemTime,
    /// `start` on the monotonic clock, and the response's end when it precedes [`Exchange::finish`].
    started: Instant,
    ended: Option<Instant>,
    id: String,
    method: String,
    raw_path: String,
    path: String,
    query: Vec<pb::KeyValue>,
    /// Every header pair as received (lowercased names), for actors.
    raw_headers: Vec<(String, String)>,
    headers: Vec<pb::KeyValue>,
    client_address: String,
    received_actor: String,
    trace_id: String,
    span_id: String,
    /// The caller's span, while the request has none of its own.
    parent_span_id: String,
    sampled: bool,
    route: Option<String>,
    body_encoding: pb::Encoding,
    body: bool,
    content_length: Option<u64>,
    limit: usize,
}

/// The head of a request as the framework presents it.
pub struct RequestHead<'a, H> {
    /// The method.
    pub method: &'a str,
    /// The path as received, percent-encoded.
    pub path: &'a str,
    /// The query as received, without the `?`.
    pub query: Option<&'a str>,
    /// The URI's authority, for HTTP/2 requests, which carry no `Host` header.
    pub authority: Option<&'a str>,
    /// Every header pair, in the order received if `header_order`.
    pub headers: H,
    /// Whether the server keeps the order of `headers`, by which the platform tells clients apart.
    pub header_order: bool,
    /// The JA4 digest of the client's TLS handshake, when the server itself saw it. Without one,
    /// [`Config::ja4_header`](crate::Config::ja4_header) applies.
    pub ja4: Option<&'a str>,
    /// The address of the connection's other end; [`Config::trusted_proxies`](crate::Config::trusted_proxies) applies.
    pub peer: Option<SocketAddr>,
    /// The matched route template, such as `/orders/{id}` or `/files/{*rest}`.
    pub route: Option<&'a str>,
    /// Whether the request has a body that may be non-empty.
    pub body: bool,
}

impl Client {
    /// Starts capturing a request seen outside a web framework.
    pub fn begin<'a, H>(&self, head: RequestHead<'a, H>) -> Exchange
    where
        H: Iterator<Item = (&'a str, &'a [u8])>,
    {
        Exchange::new(self, head).0
    }
}

impl Exchange {
    /// Like [`set_principal`], for a manually captured request. Takes precedence over the person's database id.
    pub fn set_principal(&self, principal: impl Into<String>) {
        *lock(&self.state.principal) = Some(principal.into());
    }

    /// A handle for recording a person, SQL statements and permissions on a manually captured request.
    /// Returns `None` when [`Config::access`](crate::Config::access) is off.
    pub fn access(&self) -> Option<crate::Access> {
        self.state.access.access()
    }

    /// Adds the next bytes of the request body. All of them count towards its size; those past
    /// [`Config::max_body_bytes`](crate::Config::max_body_bytes) are not kept.
    pub fn body(&self, chunk: &[u8]) {
        self.state.tap(chunk, self.limit);
    }

    /// Names the sampled span that is this request, such as a gateway's server span, on the event. It joins the event
    /// to that span on the platform, so export the span too.
    pub fn set_span(&mut self, trace_id: [u8; 16], span_id: [u8; 8]) {
        self.trace_id = format!("{:032x}", u128::from_be_bytes(trace_id));
        self.span_id = format!("{:016x}", u64::from_be_bytes(span_id));
        self.parent_span_id = String::new();
        self.sampled = true;
    }

    /// The matched route template as the event's operation names it: what the request's span carries as `http.route`.
    pub fn route(&self) -> Option<&str> {
        self.route.as_deref().map(|r| r.strip_suffix("{$}").unwrap_or(r))
    }

    /// Ends the request's duration now, for a response that was complete before [`Exchange::finish`] is called.
    pub fn end(&mut self) {
        self.ended = Some(Instant::now());
    }

    /// Queues the event with the final status and the number of response body bytes.
    pub fn finish(self, status: u16, size: u64) {
        self.complete(status, size, None);
    }

    /// Reads the request head. Returns the exchange and, when the request carries no `X-Request-Id`, the id to set
    /// on it.
    pub(crate) fn new<'a, H>(client: &Client, head: RequestHead<'a, H>) -> (Exchange, Option<String>)
    where
        H: Iterator<Item = (&'a str, &'a [u8])>,
    {
        let settings = client.settings();
        let mut raw_headers = Vec::new();
        let mut headers = Vec::new();
        let ja4_header = settings.ja4_header.as_ref().map_or("", |n| n.as_str());
        let mut order = head.header_order.then(String::new);
        for (name, value) in head.headers {
            let name = name.to_ascii_lowercase();
            if name != ja4_header {
                add_name(&mut order, &name);
            }
            let shown = if name == "authorization" || name == "cookie" {
                value.len().to_string()
            } else {
                valid_utf8(value).into_owned()
            };
            raw_headers.push((name.clone(), String::from_utf8_lossy(value).into_owned()));
            headers.push(pb::KeyValue { key: name, value: shown });
        }
        if !raw_headers.iter().any(|(n, _)| n == "host")
            && let Some(a) = head.authority.filter(|a| !a.is_empty())
        {
            headers.push(pb::KeyValue { key: "host".into(), value: valid_utf8(a.as_bytes()).into_owned() });
        }
        headers.sort_by(|a, b| a.key.cmp(&b.key));
        let ja4 = head.ja4.or_else(|| {
            let mut values = raw_headers.iter().filter(|(n, _)| n == ja4_header).map(|(_, v)| v.as_str());
            let trusted = head.peer.is_some_and(|p| trusts(&settings.trusted_proxies, crate::instance::canonical_ip(p.ip())));
            values.next().filter(|_| trusted && values.next().is_none())
        });
        let fingerprint = [("http.headers", order.as_deref()), ("tls.ja4", ja4.filter(|v| is_ja4(v)))]
            .into_iter()
            .filter_map(|(k, v)| Some(pb::KeyValue { key: k.into(), value: v.filter(|v| !v.is_empty())?.into() }))
            .collect();
        let mut x = Exchange {
            client: client.clone(),
            state: Arc::new(State {
                access: crate::access::Scope::new(settings.access.clone()),
                principal: Mutex::new(None),
                actor: Mutex::new(None),
                fingerprint: Mutex::new(fingerprint),
                body: Mutex::new(Tap::default()),
            }),
            start: SystemTime::now(),
            started: Instant::now(),
            ended: None,
            id: String::new(),
            method: valid_utf8(head.method.as_bytes()).to_uppercase(),
            raw_path: head.path.to_owned(),
            path: valid_utf8(&percent_decode(head.path.as_bytes(), false)).into_owned(),
            query: parse_query(head.query.unwrap_or("")),
            raw_headers,
            headers,
            client_address: String::new(),
            received_actor: String::new(),
            trace_id: String::new(),
            span_id: String::new(),
            parent_span_id: String::new(),
            sampled: false,
            route: head.route.map(normalize_route),
            body_encoding: pb::Encoding::Unspecified,
            body: head.body,
            content_length: None,
            limit: settings.max_body_bytes,
        };
        x.content_length = x.raw_header("content-length").and_then(|v| v.trim().parse().ok());
        x.body_encoding = body_encoding(x.raw_header("content-type").unwrap_or(""));
        x.client_address = client_address(head.peer, &x.raw_headers, &settings.trusted_proxies);
        // The header names the caller's span, not this request's.
        if let Some((trace, parent, sampled)) = x.raw_header("traceparent").and_then(trace_parent) {
            (x.trace_id, x.parent_span_id, x.sampled) = (trace, parent, sampled);
        }
        x.join_span();
        x.received_actor = match &settings.actor.0 {
            ActorKind::ClientAddress => x.client_address.clone(),
            ActorKind::Header(n) => x.raw_header(n).unwrap_or("").to_owned(),
            ActorKind::Cookie(n) => x.cookie(n).unwrap_or("").to_owned(),
            _ => String::new(),
        };
        let set = match x.raw_header("x-request-id") {
            Some(id) => {
                x.id = valid_utf8(id.as_bytes()).into_owned();
                None
            }
            None => {
                x.id = crate::request_id();
                Some(x.id.clone())
            }
        };
        (x, set)
    }

    /// Runs the handler as this request. Tracing that instruments the handler's future activates the server span
    /// only while it is polled, so the span is joined here too. A panic is a failure without a response, and
    /// continues to the server once captured.
    pub(crate) async fn run<F: Future>(mut self, handler: F) -> (Exchange, F::Output) {
        self.join_span();
        let mut handler = pin!(REQUEST.scope(self.state.clone(), handler));
        let result = std::future::poll_fn(|cx| match catch_unwind(AssertUnwindSafe(|| handler.as_mut().poll(cx))) {
            Ok(poll) => poll.map(Ok),
            Err(panic) => Poll::Ready(Err(panic)),
        })
        .await;
        match result {
            Ok(out) => (self, out),
            Err(panic) => {
                self.complete(500, 0, None);
                resume_unwind(panic)
            }
        }
    }

    /// Joins the request to the active OpenTelemetry span: tracing wraps the adapter, so that span is this
    /// request's server span. The event takes its ids, and the span the matched route, which tracing around the
    /// router may not know. A remote span context is the caller's span.
    fn join_span(&mut self) {
        #[cfg(feature = "opentelemetry")]
        {
            use opentelemetry::trace::TraceContextExt as _;
            let cx = opentelemetry::Context::current();
            let span = cx.span();
            let sc = span.span_context();
            let span_id = sc.span_id().to_string();
            if !sc.is_valid() || sc.is_remote() || span_id == self.span_id {
                return;
            }
            (self.trace_id, self.span_id, self.sampled) = (sc.trace_id().to_string(), span_id, sc.is_sampled());
            self.parent_span_id = String::new();
            self.set_span_route();
        }
    }

    #[cfg(feature = "opentelemetry")]
    fn set_span_route(&self) {
        use opentelemetry::trace::TraceContextExt as _;
        if let Some(route) = self.route() {
            let route = opentelemetry::KeyValue::new("http.route", route.to_owned());
            opentelemetry::Context::current().span().set_attribute(route);
        }
    }

    /// Replaces the route with the one the framework's router chose, when it is only certain after routing.
    #[cfg(feature = "actix-web")]
    pub(crate) fn set_route(&mut self, route: Option<&str>) {
        let route = route.map(normalize_route);
        if route != self.route {
            self.route = route;
            #[cfg(feature = "opentelemetry")]
            self.set_span_route();
        }
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// The capture limit of the request body.
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    pub(crate) fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    fn raw_header(&self, name: &str) -> Option<&str> {
        self.raw_headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn cookie(&self, name: &str) -> Option<&str> {
        self.raw_headers.iter().filter(|(n, _)| n == "cookie").find_map(|(_, line)| {
            line.split(';').find_map(|c| {
                let (k, v) = c.trim().split_once('=')?;
                (k == name).then(|| v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v))
            })
        })
    }

    /// Completes the exchange with the final status and the response body bytes written. `params` are the route's
    /// bound path parameters when the framework reports them; else they are read from the route template.
    pub(crate) fn complete(self, status: u16, size: u64, params: Option<Vec<pb::KeyValue>>) {
        let duration = self.ended.unwrap_or_else(Instant::now) - self.started;
        let status = if status == 0 { 200 } else { status };
        // An authority-form target has no path, which means `/`.
        let route = self.route().unwrap_or(if self.path.is_empty() { "/" } else { &self.path });
        let operation = vec![
            pb::KeyValue { key: "method".into(), value: self.method.clone() },
            pb::KeyValue { key: "route".into(), value: route.to_owned() },
        ];
        let params = params.unwrap_or_else(|| self.route.as_deref().map(|r| path_params(r, &self.raw_path)).unwrap_or_default());
        let mut body = pb::Part { name: "body".into(), encoding: self.body_encoding as i32, ..Default::default() };
        if self.body {
            let tap = lock(&self.state.body);
            let size = tap.total.max(self.content_length.unwrap_or(0));
            body.size = size;
            body.truncated = size > self.limit as u64;
            body.data = tap.prefix[..tap.prefix.len().min(self.limit)].to_vec();
        }
        let fingerprint = std::mem::take(&mut *lock(&self.state.fingerprint));
        let matched = status != 405 && self.route().is_some_and(|r| !r.is_empty());
        let (id, access) = self.state.access.finish(matched);
        let principal = lock(&self.state.principal).take().filter(|p| !p.is_empty()).or(id);
        let actor = match lock(&self.state.actor).take() {
            Some(a) => a,
            None => match &self.client.settings().actor.0 {
                ActorKind::Func(f) => f(&RequestInfo { x: &self }).unwrap_or_default(),
                _ => self.received_actor.clone(),
            },
        };
        let pairs = |name: &str, origin: pb::Origin, source_wide: bool, pairs: Vec<pb::KeyValue>| pb::Part {
            name: name.into(),
            source_wide,
            origin: origin as i32,
            encoding: pb::Encoding::Pairs as i32,
            pairs,
            ..Default::default()
        };
        let response = vec![
            pb::KeyValue { key: "status".into(), value: status.to_string() },
            pb::KeyValue { key: "size".into(), value: size.to_string() },
        ];
        let ev = pb::Event {
            id: self.id,
            ts: self.start.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64),
            trace_id: self.trace_id,
            span_id: self.span_id,
            parent_span_id: self.parent_span_id,
            trace_sampled: self.sampled,
            source: SOURCE.into(),
            operation,
            // The service had no handler: the method is not allowed, or no route matched.
            unmatched: status == 405 || (status == 404 && self.route.is_none()),
            parts: vec![
                pairs("path", pb::Origin::Client, false, params),
                pairs("query", pb::Origin::Client, false, self.query),
                pairs("header", pb::Origin::Client, true, self.headers),
                body,
                pairs("response", pb::Origin::Service, false, response),
            ],
            client_address: self.client_address,
            principal: principal.unwrap_or_default(),
            access,
            actor: cap_actor(&actor),
            fingerprint,
            duration_us: duration.as_micros() as u64,
            ..Default::default()
        };
        self.client.capture(ev);
    }
}

/// The pairs of an event's operation as sent, `KEY=VALUE` each.
#[cfg(test)]
pub(crate) fn operation_text(ev: &pb::Event) -> String {
    ev.operation.iter().map(|p| format!("{}={}", p.key, p.value)).collect::<Vec<_>>().join(" ")
}

impl State {
    fn set_fingerprint(&self, key: &str, value: &str) {
        let valid = (1..=MAX_TRAIT_KEY).contains(&key.len())
            && key != "caller"
            && key.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
            && (1..=MAX_TRAIT_VALUE).contains(&value.len());
        if !valid {
            return;
        }
        let mut pairs = lock(&self.fingerprint);
        if let Some(pair) = pairs.iter_mut().find(|p| p.key == key) {
            pair.value = value.into();
        } else if pairs.len() < MAX_TRAITS {
            pairs.push(pb::KeyValue { key: key.into(), value: value.into() });
        }
    }

    /// Taps request body bytes as the handler (or the adapter's prefetch) reads them.
    pub(crate) fn tap(&self, chunk: &[u8], limit: usize) {
        let mut t = lock(&self.body);
        t.total += chunk.len() as u64;
        let room = (limit + 1).saturating_sub(t.prefix.len());
        t.prefix.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }
}

/// How many body bytes an adapter reads before the handler runs: those of a declared `Content-Length` up to the
/// capture limit plus one. A body without a declared length (a stream) is only tapped as the handler reads it,
/// because prefetching could wait on a client that waits on the response.
pub(crate) fn prefetch_len(x: &Exchange) -> usize {
    match x.content_length() {
        Some(n) => n.min(x.limit() as u64 + 1) as usize,
        None => 0,
    }
}

/// `{*rest}` (axum) as `{rest...}`, `{name:regex}` (actix-web) as `{name}`: the contract's wildcard forms.
fn normalize_route(route: &str) -> String {
    let mut out = String::with_capacity(route.len());
    let mut rest = route;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        // A regex may hold braces itself: `{id:\d{4}}`.
        let mut depth = 0;
        let close = rest[open..].find(|c| {
            depth += i32::from(c == '{') - i32::from(c == '}');
            depth == 0
        });
        let Some(close) = close.map(|c| open + c) else { break };
        let inner = &rest[open + 1..close];
        if let Some(name) = inner.strip_prefix('*') {
            out.push('{');
            out.push_str(name);
            out.push_str("...}");
        } else {
            out.push('{');
            out.push_str(inner.split_once(':').map_or(inner, |(n, _)| n));
            out.push('}');
        }
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    out
}

/// The values the wildcards of `route` (`/files/{dir}/{rest...}`) bind in `raw_path`, in route order. A wildcard
/// may have a literal prefix and suffix within its segment; `{$}` binds nothing.
fn path_params(route: &str, raw_path: &str) -> Vec<pb::KeyValue> {
    let mut out = Vec::new();
    let mut path = raw_path.split('/');
    for seg in route.split('/') {
        let Some(open) = seg.find('{') else {
            path.next();
            continue;
        };
        let Some(close) = seg.rfind('}') else {
            path.next();
            continue;
        };
        let (prefix, name, suffix) = (&seg[..open], &seg[open + 1..close], &seg[close + 1..]);
        if name == "$" {
            break;
        }
        let value = if let Some(name) = name.strip_suffix("...") {
            let rest: Vec<&str> = path.by_ref().collect();
            out.push(kv(name, &rest.join("/")));
            break;
        } else {
            path.next().unwrap_or("")
        };
        let value = value.strip_prefix(prefix).and_then(|v| v.strip_suffix(suffix)).unwrap_or(value);
        out.push(kv(name, value));
    }
    out
}

fn kv(name: &str, raw: &str) -> pb::KeyValue {
    pb::KeyValue { key: name.into(), value: valid_utf8(&percent_decode(raw.as_bytes(), false)).into_owned() }
}

/// How `detect` decodes a body with this `Content-Type`.
fn body_encoding(content_type: &str) -> pb::Encoding {
    let media = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if media.contains("json") {
        pb::Encoding::Json
    } else if media == "application/x-www-form-urlencoded" {
        pb::Encoding::Form
    } else if media.starts_with("multipart/") {
        pb::Encoding::Multipart
    } else {
        pb::Encoding::Unspecified
    }
}

/// Appends a header's name to `order`, once, unless `http.headers` leaves it out. An order that grows beyond what a
/// fingerprint's value may hold is none.
fn add_name(order: &mut Option<String>, name: &str) {
    let Some(names) = order else { return };
    if LEFT_OUT.contains(&name)
        || LEFT_OUT_PREFIXES.iter().any(|p| name.starts_with(p))
        || names.split(',').any(|n| n == name)
    {
        return;
    }
    if names.len() + 1 + name.len() > MAX_TRAIT_VALUE {
        *order = None;
        return;
    }
    if !names.is_empty() {
        names.push(',');
    }
    names.push_str(name);
}

/// Whether `v` is a JA4 digest: `[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}`.
fn is_ja4(v: &str) -> bool {
    v.len() == 36
        && v.bytes().enumerate().all(|(i, c)| match i {
            10 | 23 => c == b'_',
            0..10 => c.is_ascii_lowercase() || c.is_ascii_digit(),
            _ => matches!(c, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// The trace id, the caller's span id and the sampled flag of a W3C `traceparent` (`00-<32 hex>-<16 hex>-<2 hex>`).
fn trace_parent(v: &str) -> Option<(String, String, bool)> {
    let f: Vec<&str> = v.trim().split('-').collect();
    let hex = |s: &str| s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    if f.len() < 4 || f[0].len() != 2 || f[0] == "ff" || f[1].len() != 32 || f[2].len() != 16 || f[3].len() != 2 {
        return None;
    }
    if (f[0] == "00" && f.len() != 4) || !f[..4].iter().all(|s| hex(s)) {
        return None;
    }
    if f[1].bytes().all(|c| c == b'0') || f[2].bytes().all(|c| c == b'0') {
        return None;
    }
    let flags = u8::from_str_radix(f[3], 16).ok()?;
    Some((f[1].to_owned(), f[2].to_owned(), flags & 1 != 0))
}

fn trusts(trusted: &[Prefix], a: IpAddr) -> bool {
    trusted.iter().any(|p| p.contains(a))
}

/// The client address: the peer's, or, when the peer is a trusted proxy, the forwarding hops walked from the
/// nearest back to the first address outside the trusted networks. A hop that is not an address ends the walk.
fn client_address(peer: Option<SocketAddr>, headers: &[(String, String)], trusted: &[Prefix]) -> String {
    let Some(peer) = peer else { return String::new() };
    let mut client = crate::instance::canonical_ip(peer.ip());
    if trusts(trusted, client) {
        let hops = forwarded_for(headers);
        for hop in hops.iter().rev() {
            let Some(a) = parse_addr(hop) else { break };
            client = a;
            if !trusts(trusted, a) {
                break;
            }
        }
    }
    client.to_string()
}

/// The client-side hops, oldest first: the `for` parameters of RFC 7239 `Forwarded` when present, else the entries
/// of `X-Forwarded-For`. A `Forwarded` element without `for` yields "".
fn forwarded_for(headers: &[(String, String)]) -> Vec<&str> {
    let lines = |name: &'static str| headers.iter().filter(move |(n, _)| n == name).map(|(_, v)| v.as_str());
    if lines("forwarded").next().is_some() {
        return lines("forwarded")
            .flat_map(|l| l.split(','))
            .map(|elem| {
                elem.split(';')
                    .filter_map(|pair| pair.trim().split_once('='))
                    .rfind(|(k, _)| k.eq_ignore_ascii_case("for"))
                    .map_or("", |(_, v)| v)
            })
            .collect();
    }
    lines("x-forwarded-for").flat_map(|l| l.split(',')).collect()
}

/// An IP address with an optional port, optionally quoted: `192.0.2.1`, `192.0.2.1:80`, `2001:db8::1`,
/// `[2001:db8::1]:80`. IPv4-mapped addresses become IPv4; zones are dropped.
fn parse_addr(s: &str) -> Option<IpAddr> {
    let s = s.trim().trim_matches('"');
    let a = s
        .parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| {
            let host = s.strip_prefix('[')?;
            let host = host.strip_suffix(']').or_else(|| host.split_once("]:").map(|(h, _)| h))?;
            host.split('%').next()?.parse::<IpAddr>().ok()
        })
        .or_else(|| s.split('%').next()?.parse::<IpAddr>().ok())?;
    Some(crate::instance::canonical_ip(a))
}

/// The raw query decoded in order: split on `&`, key and value on the first `=`, `+` a space. A pair with an
/// invalid escape keeps its raw text.
fn parse_query(raw: &str) -> Vec<pb::KeyValue> {
    raw.split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let un = |s: &str| valid_utf8(&percent_decode(s.as_bytes(), true)).into_owned();
            pb::KeyValue { key: un(k), value: un(v) }
        })
        .collect()
}

/// Percent-decodes `s` (`+` as a space when `plus`); invalid escapes leave `s` unchanged.
fn percent_decode(s: &[u8], plus: bool) -> Cow<'_, [u8]> {
    if !s.iter().any(|&c| c == b'%' || (plus && c == b'+')) {
        return Cow::Borrowed(s);
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => match (s.get(i + 1).copied().and_then(hex), s.get(i + 2).copied().and_then(hex)) {
                (Some(h), Some(l)) => {
                    out.push(h << 4 | l);
                    i += 3;
                    continue;
                }
                _ => return Cow::Borrowed(s),
            },
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    Cow::Owned(out)
}

/// `s` with each byte that is not part of a valid UTF-8 sequence replaced by U+FFFD.
pub(crate) fn valid_utf8(s: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(s) {
        Ok(v) => Cow::Borrowed(v),
        Err(_) => {
            let mut out = String::with_capacity(s.len() + 8);
            let mut rest = s;
            loop {
                match std::str::from_utf8(rest) {
                    Ok(v) => {
                        out.push_str(v);
                        break;
                    }
                    Err(e) => {
                        let (valid, after) = rest.split_at(e.valid_up_to());
                        out.push_str(std::str::from_utf8(valid).unwrap());
                        let bad = e.error_len().unwrap_or(after.len());
                        out.extend(std::iter::repeat_n('\u{FFFD}', bad));
                        rest = &after[bad..];
                    }
                }
            }
            Cow::Owned(out)
        }
    }
}

/// `s` as valid UTF-8 of at most 256 bytes, cut at a character boundary.
fn cap_actor(s: &str) -> String {
    let s = valid_utf8(s.as_bytes());
    if s.len() <= MAX_ACTOR {
        return s.into_owned();
    }
    let mut n = MAX_ACTOR;
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(normalize_route("/files/{dir}/{*rest}"), "/files/{dir}/{rest...}");
        assert_eq!(normalize_route("/users/{id:\\d+}/x"), "/users/{id}/x");
        assert_eq!(normalize_route("/reports/{year:\\d{4}}/{month:\\d{2}}"), "/reports/{year}/{month}");
        let p = path_params("/files/{dir}/{rest...}", "/files/a/b/c.txt");
        assert_eq!(p, vec![kv("dir", "a"), kv("rest", "b/c.txt")]);
        let p = path_params("/img/{name}.png", "/img/cat%20x.png");
        assert_eq!(p[0].value, "cat x");
        assert!(path_params("/api/{$}", "/api/").is_empty());
    }

    #[test]
    fn utf8_per_byte() {
        assert_eq!(valid_utf8(b"\xff7"), "\u{FFFD}7");
        assert_eq!(valid_utf8(b"a\xe2\x82"), "a\u{FFFD}\u{FFFD}");
        assert_eq!(valid_utf8("é".as_bytes()), "é");
        assert_eq!(cap_actor(&"é".repeat(200)).len(), 256);
    }

    #[test]
    fn queries() {
        let q = parse_query("a=1&b=x+y&&c=%zz&d=%41;e");
        let got: Vec<(&str, &str)> = q.iter().map(|kv| (kv.key.as_str(), kv.value.as_str())).collect();
        assert_eq!(got, [("a", "1"), ("b", "x y"), ("c", "%zz"), ("d", "A;e")]);
    }

    #[test]
    fn traceparents() {
        assert_eq!(
            trace_parent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            Some(("4bf92f3577b34da6a3ce929d0e0e4736".into(), "00f067aa0ba902b7".into(), true))
        );
        assert_eq!(trace_parent("00-00000000000000000000000000000000-00f067aa0ba902b7-01"), None);
        assert_eq!(trace_parent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-x"), None);
        assert!(trace_parent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-x").is_some());
    }

    #[test]
    fn addresses() {
        assert_eq!(parse_addr("\"[2001:db8:cafe::17]:4711\""), Some("2001:db8:cafe::17".parse().unwrap()));
        assert_eq!(parse_addr("::ffff:10.0.0.1"), Some("10.0.0.1".parse().unwrap()));
        assert_eq!(parse_addr("unknown"), None);
    }
}
