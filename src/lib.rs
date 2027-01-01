//! Ember for Rust: capture HTTP requests and OpenTelemetry spans of a service. A background thread extracts
//! observations, redacts values and seals the redacted records locally with the edge-core module the Go and Node.js
//! SDKs embed (ADR 0020), then sends signed batches to the platform's edge API. No agent or collector is required.
//!
//! The client never blocks, alters or fails requests (ADR 0003): captured items wait in one bounded queue per
//! client, and a full queue drops new items and counts them. With a connection key the client registers as an
//! instance with the key's enrollment credential and signs every request with an instance key it generates in
//! memory (ADR 0010).
//!
//! ```no_run
//! # async fn run() -> Result<(), Box<dyn std::error::Error>> {
//! // EMBER_SERVICE=shop and EMBER_KEY (or EMBER_KEY_FILE) from the environment.
//! let ember = ember::Client::from_env()?;
//! # #[cfg(feature = "axum")] {
//! let app: axum::Router = axum::Router::new()
//!     .route("/orders/{id}", axum::routing::get(|| async { "order" }))
//!     .layer(ember.layer());
//! # }
//! // … serve app …
//! ember.close(std::time::Duration::from_secs(5)).await?;
//! # Ok(()) }
//! ```

#![warn(missing_docs)]
// Without a web framework adapter only the span exporter captures.
#![cfg_attr(not(any(feature = "tower", feature = "actix-web")), allow(dead_code))]

mod access;
#[cfg(feature = "actix-web")]
pub mod actix;
#[cfg(all(test, feature = "tower"))]
mod e2e;
mod http;
mod instance;
mod key;
#[cfg(feature = "opentelemetry")]
mod otel;
#[allow(clippy::all, missing_docs, dead_code)]
mod pb {
    include!("pb/ember.v1.rs");
}
#[cfg(all(test, feature = "axum", feature = "actix-web"))]
mod operations;
mod producer;
mod redact;
mod sign;
#[cfg(feature = "tower")]
pub mod tower;
mod worker;

use std::collections::HashMap;
use std::fmt;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use prost::Message;
use zeroize::Zeroizing;

pub use access::{Access, Statement, Value, access, claim, record_statement, set_person};
pub use http::{Actor, Exchange, RequestHead, RequestInfo, set_actor, set_fingerprint, set_principal};
pub use key::{Key, TokenSource};
#[cfg(feature = "opentelemetry")]
pub use otel::SpanExporter;
pub use producer::Runtime;

use worker::{Counters, Queue};

/// The default capture limit of request bodies: 64 KiB.
const DEFAULT_MAX_BODY_BYTES: usize = 64 << 10;
/// The default bound of encoded items waiting to be sent: 8 MiB.
const DEFAULT_QUEUE_BYTES: usize = 8 << 20;

/// An invalid configuration, or items that could not be sent at [`Client::close`]. Messages never contain key
/// material or captured data.
#[derive(Debug, Clone)]
pub struct Error(String);

impl Error {
    pub(crate) fn config(msg: impl Into<String>) -> Error {
        Error(msg.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ember: {}", self.0)
    }
}

impl std::error::Error for Error {}

/// Configures a [`Client`]. Start with [`Config::new`] or [`Config::from_env`].
pub struct Config {
    service: Option<String>,
    key: Option<Key>,
    api_url: Option<String>,
    instance_name: Option<String>,
    instance_params: HashMap<String, String>,
    trusted_proxies: Vec<String>,
    ja4_header: String,
    actor: Actor,
    access: bool,
    framework_tables: Vec<String>,
    redact: String,
    identity_key: Option<Zeroizing<Vec<u8>>>,
    max_body_bytes: usize,
    queue_bytes: usize,
    runtime: Runtime,
    recorder: Option<Box<dyn Write + Send>>,
}

impl Config {
    /// A configuration for the service node `service` (ADR 0021), without a connection key: such a client forwards
    /// nothing until [`Config::key`] sets one.
    pub fn new(service: impl Into<String>) -> Config {
        Config {
            service: Some(service.into()),
            key: None,
            api_url: None,
            instance_name: None,
            instance_params: HashMap::new(),
            trusted_proxies: Vec::new(),
            ja4_header: String::new(),
            actor: Actor::None,
            access: true,
            framework_tables: vec!["session".into(), "sessions".into()],
            redact: String::new(),
            identity_key: None,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            queue_bytes: DEFAULT_QUEUE_BYTES,
            runtime: Runtime::Auto,
            recorder: None,
        }
    }

    /// A configuration from the environment: the service from `EMBER_SERVICE`, the connection key from `EMBER_KEY`
    /// (its text) or `EMBER_KEY_FILE` (a file holding it), the edge API URL override from `EMBER_API_URL`
    /// ([`Config::api_url`]), trusted proxies from `EMBER_TRUSTED_PROXIES` (comma-separated networks), the
    /// header that holds the JA4 digest from `EMBER_JA4_HEADER` ([`Config::ja4_header`]), redaction rules from
    /// `EMBER_REDACT` ([`Config::redact`]), and the identity key from `EMBER_IDENTITY_KEY` or the file
    /// `EMBER_IDENTITY_KEY_FILE` names ([`Config::identity_key`]). Without a connection key the client forwards
    /// nothing, so a service runs unchanged where Ember is not configured. An invalid connection key, both identity
    /// key variables and an unreadable or empty identity key file are errors. `EMBER_ACCESS` switches access
    /// capture on or off; `EMBER_FRAMEWORK_TABLES` replaces the comma-separated list of tables to ignore.
    pub fn from_env() -> Result<Config, Error> {
        let service = std::env::var("EMBER_SERVICE").ok().filter(|s| !s.is_empty());
        let mut cfg = Config::new(String::new());
        cfg.service = service;
        cfg.key = Key::from_env()?;
        cfg.api_url = std::env::var("EMBER_API_URL").ok();
        cfg.redact = redact::rules_from_env()?;
        cfg.identity_key = redact::identity_key_from_env()?;
        if let Ok(proxies) = std::env::var("EMBER_TRUSTED_PROXIES") {
            cfg.trusted_proxies = proxies.split(',').map(str::trim).filter(|p| !p.is_empty()).map(Into::into).collect();
        }
        cfg.ja4_header = std::env::var("EMBER_JA4_HEADER").unwrap_or_default();
        if let Some(value) = std::env::var_os("EMBER_ACCESS") {
            cfg.access = access::enabled(value.to_str().ok_or_else(|| Error::config("invalid EMBER_ACCESS"))?)?;
        }
        if let Some(value) = std::env::var_os("EMBER_FRAMEWORK_TABLES") {
            let names = value.to_str().ok_or_else(|| Error::config("invalid EMBER_FRAMEWORK_TABLES"))?;
            if !names.trim().is_empty() {
                cfg = cfg.framework_tables(names.split(','));
            }
        }
        Ok(cfg)
    }

    /// Sets the service node name.
    pub fn service(mut self, service: impl Into<String>) -> Config {
        self.service = Some(service.into());
        self
    }

    /// Sets the connection key (ADR 0010) of the platform's edge API. In the background the client registers as an
    /// instance with the key's enrollment credential and sends sealed batches. HTTPS is required except for
    /// loopback IPs or isolated tests with `EMBER_ALLOW_INSECURE_HTTP=1`. Items wait in the queue until the
    /// instance is registered. Platform failures are logged and counted, never returned.
    pub fn key(mut self, key: Key) -> Config {
        self.key = Some(key);
        self
    }

    /// Overrides the edge API URL of the connection key, such as `https://edge.lab.ember.cloudproud.io`, for
    /// registration and every request; the key's credential stays. Empty (after trimming) keeps the key's URL. The
    /// URL follows the key's rules: http or https with a host, no user information, query or fragment, and HTTPS
    /// outside loopback unless `EMBER_ALLOW_INSECURE_HTTP=1`. An invalid URL fails [`Client::new`]. Replaces
    /// `EMBER_API_URL` read by [`Config::from_env`].
    pub fn api_url(mut self, url: impl Into<String>) -> Config {
        self.api_url = Some(url.into());
        self
    }

    /// Sets what operators call this instance (ADR 0009): 1-256 bytes without control characters. A label, not an
    /// identity; defaults to the hostname.
    pub fn instance_name(mut self, name: impl Into<String>) -> Config {
        self.instance_name = Some(name.into());
        self
    }

    /// Adds an instance param: a claim describing this instance (docs/contract.md, "Edge API"), such as `region`,
    /// `deployment` or `commit` (40 or 64 lowercase hex digits). Keys are 1-64 of `[a-z0-9_.-]`, values 1-256 bytes
    /// without control characters, at most 32 together with the well-known ones the SDK fills (`host`, `ip`, `pid`,
    /// `started_at`, `sdk`, `sdk_version`), which a param of the same key replaces. Params are stored raw on the
    /// platform: never put secrets or client data in them.
    pub fn instance_param(mut self, key: impl Into<String>, value: impl Into<String>) -> Config {
        self.instance_params.insert(key.into(), value.into());
        self
    }

    /// Sets the networks of the reverse proxies and load balancers in front of the service (`10.0.0.0/8`, or one
    /// address). For a request from one of them, the client address is taken from the forwarding headers (RFC 7239
    /// `Forwarded`, else `X-Forwarded-For`), walked from the nearest hop back to the first address outside these
    /// networks. Other peers keep their own address, because clients write forwarding headers themselves.
    pub fn trusted_proxies<I, S>(mut self, networks: I) -> Config
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.trusted_proxies = networks.into_iter().map(Into::into).collect();
        self
    }

    /// Names the header in which a trusted proxy gives the [JA4](https://github.com/FoxIO-LLC/ja4) digest of the client's
    /// TLS handshake. It counts only from a peer inside [`Config::trusted_proxies`], and the proxy must overwrite what a
    /// client sends under that name. Empty (after trimming), the default, reads none. Another name than a header's fails
    /// [`Client::new`]. Replaces `EMBER_JA4_HEADER` read by [`Config::from_env`].
    pub fn ja4_header(mut self, name: impl Into<String>) -> Config {
        self.ja4_header = name.into();
        self
    }

    /// Sets the service's actor key: what each request's event carries as its actor, so that the platform can tie
    /// together the requests of one actor by its keyed hash. [`set_actor`] replaces it for a request.
    pub fn actor(mut self, actor: Actor) -> Config {
        self.actor = actor;
        self
    }

    /// Enables (the default) or disables [`set_person`], [`record_statement`] and [`claim`], including the
    /// principal taken from the person's id. An explicit [`set_principal`] is independent of this switch.
    pub fn access(mut self, enabled: bool) -> Config {
        self.access = enabled;
        self
    }

    /// Replaces the tables to ignore for access capture (default: `session`, `sessions`). Use unqualified
    /// table names; comparison ignores ASCII case. An empty list excludes nothing.
    pub fn framework_tables<I, S>(mut self, names: I) -> Config
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.framework_tables = names.into_iter().filter_map(|s| {
            let name = s.as_ref().trim();
            (!name.is_empty()).then(|| name.to_owned())
        }).collect();
        self
    }

    /// Sets what is replaced by `[redacted]` before anything is hashed or sealed (docs/contract.md, "Redaction"):
    /// rules separated by commas or whitespace, such as `query.*, !query.limit, header.referer, body.**.email`. The
    /// last matching rule wins, and `!` keeps what a rule matches. Secret fields, such as passwords and tokens, are
    /// redacted without rules. The background thread checks the rules: if they are invalid it logs an error and the
    /// client sends nothing. Replaces `EMBER_REDACT` read by [`Config::from_env`].
    pub fn redact(mut self, rules: impl Into<String>) -> Config {
        self.redact = rules.into();
        self
    }

    /// Sets your secret HMAC key for identities: principals, actors and client addresses become keyed hashes before
    /// anything is sealed, and only you can tell whom one stands for. 32-1024 bytes, surrounding whitespace ignored;
    /// another length fails [`Client::new`]. Ember never receives the key. A new key makes every identity new.
    /// Replaces the key read by [`Config::from_env`].
    pub fn identity_key(mut self, key: impl Into<Vec<u8>>) -> Config {
        self.identity_key = Some(Zeroizing::new(key.into()));
        self
    }

    /// Sets the capture limit of request bodies; 64 KiB by default.
    pub fn max_body_bytes(mut self, n: usize) -> Config {
        self.max_body_bytes = n;
        self
    }

    /// Bounds the encoded items waiting to be sent, including the batch being sent or retried; 8 MiB by default.
    /// Enqueueing never blocks: an item that does not fit is dropped and counted.
    pub fn queue_bytes(mut self, n: usize) -> Config {
        self.queue_bytes = n;
        self
    }

    /// Selects the sealing runtime.
    pub fn runtime(mut self, runtime: Runtime) -> Config {
        self.runtime = runtime;
        self
    }

    /// Writes every captured event, length-delimited protobuf, to `w` on the request path, platform or not. Events
    /// omit access but carry the principal and request bodies without redaction. For development and tests only;
    /// keep the file private.
    pub fn recorder(mut self, w: impl Write + Send + 'static) -> Config {
        self.recorder = Some(Box::new(w));
        self
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("service", &self.service)
            .field("key", &self.key)
            .field("api_url", &self.api_url)
            .field("instance_name", &self.instance_name)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("ja4_header", &self.ja4_header)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("queue_bytes", &self.queue_bytes)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

/// Cumulative client counters. Every queued item ends up in exactly one of `sent`, `refused` and `unsent`; `full`
/// and `oversize` items were never queued.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// HTTP events captured.
    pub events: u64,
    /// Trace exports captured by the OpenTelemetry span exporter; a large export counts once per part.
    pub traces: u64,
    /// Items the platform accepted.
    pub sent: u64,
    /// Items dropped because the queue was full.
    pub full: u64,
    /// Items dropped because they exceed 1 MiB encoded.
    pub oversize: u64,
    /// Items of batches the platform refused (a 4xx other than 401 and 429).
    pub refused: u64,
    /// Items that failed sealing, were still queued at close, or were captured after it.
    pub unsent: u64,
    /// Failed platform requests and registrations, encoding and recording errors.
    pub errors: u64,
}

/// A network of trusted proxies.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Prefix {
    addr: IpAddr,
    bits: u8,
}

impl Prefix {
    fn parse(s: &str) -> Option<Prefix> {
        let (addr, bits) = match s.split_once('/') {
            Some((a, b)) => (a.parse::<IpAddr>().ok()?, b.parse::<u8>().ok()?),
            None => {
                let a = s.parse::<IpAddr>().ok()?;
                (a, if a.is_ipv4() { 32 } else { 128 })
            }
        };
        let addr = instance::canonical_ip(addr);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= max).then(|| Prefix { addr: mask(addr, bits), bits })
    }

    pub(crate) fn contains(&self, a: IpAddr) -> bool {
        a.is_ipv4() == self.addr.is_ipv4() && mask(a, self.bits) == self.addr
    }
}

fn mask(a: IpAddr, bits: u8) -> IpAddr {
    match a {
        IpAddr::V4(v) => IpAddr::V4((u32::from(v) & u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0)).into()),
        IpAddr::V6(v) => IpAddr::V6((u128::from(v) & u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0)).into()),
    }
}

/// What the request path reads.
pub(crate) struct Settings {
    pub trusted_proxies: Vec<Prefix>,
    pub ja4_header: Option<::http::HeaderName>,
    pub actor: Actor,
    pub access: Option<Arc<[String]>>,
    pub max_body_bytes: usize,
}

struct Inner {
    settings: Settings,
    #[cfg(feature = "opentelemetry")]
    sql: otel::Sql,
    counters: Arc<Counters>,
    queue: Option<Arc<Queue>>,
    stop: Mutex<Option<tokio::sync::oneshot::Sender<worker::Stop>>>,
    instance_id: Arc<Mutex<Option<String>>>,
    recorder: Option<Mutex<Box<dyn Write + Send>>>,
}

/// Captures events and forwards them and span exports to the platform. Cheap to clone: clones share one queue and
/// one background thread, which stop at [`Client::close`] or when the last clone is dropped.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").field("instance_id", &self.instance_id()).finish_non_exhaustive()
    }
}

impl Client {
    /// Validates `config` and starts the client. It sends nothing itself: with a key, registration and delivery run
    /// on a background thread. Only invalid configuration is an error; an unreachable or refusing platform is
    /// logged and counted, and so are invalid redaction rules, with which nothing is sent. Works with any async
    /// runtime, or none.
    pub fn new(config: Config) -> Result<Client, Error> {
        let runtime = config.runtime.resolve()?;
        let trusted_proxies = config
            .trusted_proxies
            .iter()
            .enumerate()
            .map(|(i, p)| Prefix::parse(p).ok_or_else(|| Error::config(format!("trusted proxy {} is not a network", i + 1))))
            .collect::<Result<Vec<_>, _>>()?;
        let ja4_header = match config.ja4_header.trim() {
            "" => None,
            name => Some(name.parse().map_err(|_| Error::config(format!("JA4 header {name:?} is not a header name")))?),
        };
        if !config.actor.valid() {
            return Err(Error::config("actor names no header or cookie"));
        }
        #[cfg(feature = "opentelemetry")]
        let sql = otel::Sql::new(&config.redact);
        let redaction = redact::encode(config.redact, config.identity_key.as_ref().map(|k| k.as_slice()))?;
        let (name, params) = instance::describe(config.instance_name, config.instance_params, SystemTime::now())?;
        let counters = Arc::new(Counters::default());
        let instance_id = Arc::new(Mutex::new(None));
        let (mut queue, mut stop) = (None, None);
        if let Some(mut key) = config.key {
            if let Some(api_url) = config.api_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                key.platform_url =
                    key::platform_url(api_url).map_err(|e| Error::config(format!("API URL {api_url}: {e}")))?;
            }
            let url = &key.platform_url;
            if url.scheme() != "https" && std::env::var("EMBER_ALLOW_INSECURE_HTTP").as_deref() != Ok("1") {
                let loopback = url
                    .host_str()
                    .map(|h| h.trim_start_matches('[').trim_end_matches(']'))
                    .and_then(|h| h.parse::<IpAddr>().ok())
                    .is_some_and(|a| a.is_loopback());
                if !loopback {
                    return Err(Error::config("platform URL requires HTTPS outside loopback"));
                }
            }
            let service = config.service.filter(|s| !s.is_empty()).ok_or_else(|| {
                Error::config("a connection key needs the service name (Config::service or EMBER_SERVICE)")
            })?;
            if matches!(key.enrollment, key::Enrollment::Federated(None)) {
                return Err(Error::config(
                    "the key is a federated identity's without a token file; supply its tokens with Key::with_token",
                ));
            }
            tracing::info!(target: "ember", %key, %service, instance_name = %name, "platform");
            let q = Arc::new(Queue::new(config.queue_bytes, counters.clone()));
            let reg = worker::Registration { key, service, name, params, runtime, redaction };
            stop = Some(
                worker::spawn(q.clone(), counters.clone(), reg, instance_id.clone())
                    .map_err(|e| Error::config(format!("cannot start the background thread: {e}")))?,
            );
            queue = Some(q);
        }
        let settings = Settings {
            trusted_proxies,
            ja4_header,
            actor: config.actor,
            access: config.access.then(|| config.framework_tables.into()),
            max_body_bytes: config.max_body_bytes,
        };
        Ok(Client {
            inner: Arc::new(Inner {
                settings,
                #[cfg(feature = "opentelemetry")]
                sql,
                counters,
                queue,
                stop: Mutex::new(stop),
                instance_id,
                recorder: config.recorder.map(Mutex::new),
            }),
        })
    }

    /// A client configured from the environment ([`Config::from_env`]).
    pub fn from_env() -> Result<Client, Error> {
        Client::new(Config::from_env()?)
    }

    /// The id the platform assigned to this client's instance (ADR 0009), or `None` without a key and while the
    /// instance is not registered. It changes when the instance registers again.
    pub fn instance_id(&self) -> Option<String> {
        self.inner.instance_id.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// A snapshot of the client counters.
    pub fn stats(&self) -> Stats {
        let c = &self.inner.counters;
        let l = |a: &std::sync::atomic::AtomicU64| a.load(Ordering::Relaxed);
        Stats {
            events: l(&c.events),
            traces: l(&c.traces),
            sent: l(&c.sent),
            full: l(&c.full),
            oversize: l(&c.oversize),
            refused: l(&c.refused),
            unsent: l(&c.unsent),
            errors: l(&c.errors),
        }
    }

    /// Cuts the items still queued into batches and gives each one attempt within `timeout`, then stops the
    /// background thread. Items it cannot send (the platform is unreachable or refuses the instance, the instance
    /// is not registered, or the time is up) are dropped, counted as unsent and reported as an error. Items
    /// captured after close are recorded but not sent. Later calls return at once.
    pub async fn close(&self, timeout: Duration) -> Result<(), Error> {
        let Some(tx) = self.inner.stop.lock().unwrap_or_else(|e| e.into_inner()).take() else { return Ok(()) };
        let (done, sent) = tokio::sync::oneshot::channel();
        let unsent = self.stats().unsent;
        if tx.send(worker::Stop { deadline: Instant::now() + timeout, done: Some(done) }).is_err() {
            return Ok(());
        }
        match sent.await {
            Ok(false) => Err(Error(format!(
                "{} captured items could not be sent before close",
                self.stats().unsent - unsent
            ))),
            _ => Ok(()),
        }
    }

    /// Encodes `ev`, records it and queues it, never waiting on the platform.
    pub(crate) fn capture(&self, mut ev: pb::Event) {
        let c = &self.inner.counters;
        Counters::add(&c.events, 1);
        if let Some(rec) = &self.inner.recorder {
            // Access is only for the local producer, even when recording raw HTTP for tests.
            let access = ev.access.take();
            let raw = ev.encode_length_delimited_to_vec();
            ev.access = access;
            let mut w = rec.lock().unwrap_or_else(|e| e.into_inner());
            if w.write_all(&raw).is_err() {
                Counters::add(&c.errors, 1);
                tracing::error!(target: "ember", "record event failed");
            }
        }
        if let Some(q) = &self.inner.queue {
            if ev.access.is_some() && prost::encoding::message::encoded_len(1, &ev) > worker::MAX_ITEM_BYTES {
                ev.access = None;
            }
            q.enqueue(pb::Capture { item: Some(pb::capture::Item::Event(ev)) }.encode_to_vec(), 1);
        }
    }

    /// Queues an encoded trace export of `spans` spans.
    #[cfg(feature = "opentelemetry")]
    pub(crate) fn capture_traces(&self, otlp: Vec<u8>, spans: usize) {
        let c = &self.inner.counters;
        Counters::add(&c.traces, 1);
        let Some(q) = &self.inner.queue else { return };
        let export = pb::TraceExport { otlp, request: String::new(), process: None };
        q.enqueue(pb::Capture { item: Some(pb::capture::Item::Traces(export)) }.encode_to_vec(), spans);
    }

    pub(crate) fn settings(&self) -> &Settings {
        &self.inner.settings
    }
}

impl Drop for Inner {
    /// Stops the background thread without sending what is queued; [`Client::close`] sends it first.
    fn drop(&mut self) {
        if let Some(tx) = self.stop.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.send(worker::Stop { deadline: Instant::now(), done: None });
        }
    }
}

/// A random UUIDv4 in canonical text form.
pub(crate) fn request_id() -> String {
    let mut u = [0u8; 16];
    let _ = getrandom::fill(&mut u);
    u[6] = (u[6] & 0x0f) | 0x40;
    u[8] = (u[8] & 0x3f) | 0x80;
    key::format_uuid(&u)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        let p = Prefix::parse("10.0.0.0/8").unwrap();
        assert!(p.contains("10.1.2.3".parse().unwrap()));
        assert!(!p.contains("11.0.0.1".parse().unwrap()));
        assert!(!p.contains("::ffff:10.0.0.1".parse::<IpAddr>().unwrap()));
        let p = Prefix::parse("2001:db8::/32").unwrap();
        assert!(p.contains("2001:db8:1::1".parse().unwrap()));
        assert!(Prefix::parse("192.0.2.1").unwrap().contains("192.0.2.1".parse().unwrap()));
        assert!(Prefix::parse("10.0.0.0/33").is_none());
        assert!(Prefix::parse("nope").is_none());
    }

    #[test]
    fn config_errors() {
        let key = Key::parse(
            "emberkey1_ChlodHRwczovL2VtYmVyLmV4YW1wbGUuY29tEhABmw9PAABwAIAAAAAAAAABGiCdYbGd7_1aYLqESvSS7CzEREnFaXsyaRlwO6wDHK5_YJwsPqM",
        )
        .unwrap();
        assert!(Client::new(Config::new("").key(key.clone())).is_err(), "no service");
        assert!(Client::new(Config::new("shop").trusted_proxies(["10.0.0.0/40"])).is_err());
        assert!(Client::new(Config::new("shop").actor(Actor::header(""))).is_err());
        assert!(Client::new(Config::new("shop").ja4_header("client ja4")).is_err());
        let insecure = Key::parse(
            "emberkey1_ChZodHRwOi8vMTI3LjAuMC4xOjE4MDgyEhABmw9PAABwAIAAAAAAAAABGiCdYbGd7_1aYLqESvSS7CzEREnFaXsyaRlwO6wDHK5_YGXUfkA",
        )
        .unwrap();
        // HTTP is allowed on loopback.
        let c = Client::new(Config::new("shop").key(insecure)).unwrap();
        assert_eq!(c.instance_id(), None);
        assert_eq!(request_id().len(), 36);
        // The API URL replaces the key's, under the same rules; empty keeps the key's.
        assert!(Client::new(Config::new("shop").key(key.clone()).api_url("http://127.0.0.1:18082")).is_ok());
        assert!(Client::new(Config::new("shop").key(key.clone()).api_url("http://192.0.2.1")).is_err());
        assert!(Client::new(Config::new("shop").key(key.clone()).api_url("https://edge.example.com/?q")).is_err());
        assert!(Client::new(Config::new("shop").key(key).api_url("ftp://edge.example.com")).is_err());
        let insecure = Key::parse(
            "emberkey1_ChZodHRwOi8vMTI3LjAuMC4xOjE4MDgyEhABmw9PAABwAIAAAAAAAAABGiCdYbGd7_1aYLqESvSS7CzEREnFaXsyaRlwO6wDHK5_YGXUfkA",
        )
        .unwrap();
        assert!(Client::new(Config::new("shop").key(insecure.clone()).api_url("  ")).is_ok());
        assert!(Client::new(Config::new("shop").key(insecure).api_url("http://192.0.2.1")).is_err());
    }
}
