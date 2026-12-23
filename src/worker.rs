//! The background worker: registration as an instance (ADR 0009, ADR 0010) and delivery of sealed capture batches
//! (docs/contract.md, "Edge API", "Capture"). It runs on a thread of its own with its own single-threaded Tokio
//! runtime, so it works under any executor or none, and sealing never runs on the service's threads. The request
//! path only calls [`Queue::enqueue`], which never blocks on the platform.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use ed25519_dalek::SigningKey;
use prost::Message;
use tokio::sync::{Notify, oneshot};
use zeroize::{Zeroize, Zeroizing};

use crate::key::{Enrollment, Key, MAX_ENROLLMENT_TOKEN, valid_uuid};
use crate::producer::{self, NewError, Producer, Runtime, SealError};
use crate::{pb, sign};

/// The media type of edge API bodies.
const PROTOBUF: &str = "application/x-protobuf";
/// Bounds the answer to a registration.
const MAX_REGISTERED: usize = 64 << 10;
/// Bounds every platform request; above the platform's 10 s receipt wait, so a slow intake answers 503.
const PLATFORM_TIMEOUT: Duration = Duration::from_secs(15);
/// How far the platform's `Date` may lie from the corrected clock before the client adopts it.
const CLOCK_SLACK: Duration = Duration::from_secs(2);

/// An encoded `Capture` item, at most.
pub(crate) const MAX_ITEM_BYTES: usize = 1 << 20;
/// Items per batch, at most.
const BATCH_ITEMS: usize = 256;
/// edge-core's limit after splitting trace exports into spans.
pub(crate) const BATCH_RECORDS: usize = 4096;
/// Encoded items per batch, at most; a larger single item goes alone.
const BATCH_BYTES: usize = 1 << 20;
const BATCH_DELAY: Duration = Duration::from_secs(1);
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(60);

/// Cumulative counters; see [`crate::Stats`].
#[derive(Default)]
pub(crate) struct Counters {
    pub events: AtomicU64,
    pub traces: AtomicU64,
    pub sent: AtomicU64,
    pub full: AtomicU64,
    pub oversize: AtomicU64,
    pub refused: AtomicU64,
    pub unsent: AtomicU64,
    pub errors: AtomicU64,
}

impl Counters {
    pub(crate) fn add(c: &AtomicU64, n: usize) {
        c.fetch_add(n as u64, Ordering::Relaxed);
    }
}

struct Item {
    raw: Vec<u8>,
    /// One event, or the spans of a trace export.
    records: usize,
}

#[derive(Default)]
struct State {
    items: VecDeque<Item>,
    /// Encoded bytes of `items`.
    waiting: usize,
    /// Events and spans of `items`.
    records: usize,
    /// Encoded bytes of `items` and of the batch in flight.
    bytes: usize,
    /// When the queue last became non-empty.
    since: Option<Instant>,
    closed: bool,
}

/// The bounded queue of encoded `Capture` items, shared by the request path and the worker.
pub(crate) struct Queue {
    state: Mutex<State>,
    wake: Notify,
    max_bytes: usize,
    counters: Arc<Counters>,
}

impl Queue {
    pub(crate) fn new(max_bytes: usize, counters: Arc<Counters>) -> Queue {
        Queue { state: Mutex::default(), wake: Notify::new(), max_bytes, counters }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues an encoded `Capture` item without blocking. An item over 1 MiB, one that does not fit and any after
    /// close are dropped and counted.
    pub(crate) fn enqueue(&self, mut raw: Vec<u8>, records: usize) {
        let c = &self.counters;
        if raw.len() > MAX_ITEM_BYTES {
            raw.zeroize();
            Counters::add(&c.oversize, 1);
            tracing::debug!(target: "ember", bytes = raw.len(), "capture item over 1 MiB; dropped");
            return;
        }
        let mut s = self.lock();
        if s.closed {
            drop(s);
            raw.zeroize();
            Counters::add(&c.unsent, 1);
            return;
        }
        if s.bytes + raw.len() > self.max_bytes {
            drop(s);
            raw.zeroize();
            Counters::add(&c.full, 1);
            tracing::debug!(target: "ember", "capture queue full; dropped");
            return;
        }
        let len = raw.len();
        s.items.push_back(Item { raw, records });
        s.bytes += len;
        s.waiting += len;
        s.records += records;
        let n = s.items.len();
        if n == 1 {
            s.since = Some(Instant::now());
        }
        // Wake the worker only when the batch timer starts or a size limit is reached.
        let wake = n == 1
            || n == BATCH_ITEMS
            || (s.waiting >= BATCH_BYTES && s.waiting - len < BATCH_BYTES)
            || (s.records >= BATCH_RECORDS && s.records - records < BATCH_RECORDS);
        drop(s);
        if wake {
            self.wake.notify_one();
        }
    }

    /// When the next batch is due: `None` while nothing is queued.
    fn due(&self) -> Option<Instant> {
        let s = self.lock();
        let since = s.since.filter(|_| !s.items.is_empty())?;
        if s.items.len() >= BATCH_ITEMS || s.waiting >= BATCH_BYTES || s.records >= BATCH_RECORDS {
            return Some(Instant::now());
        }
        Some(since + BATCH_DELAY)
    }

    /// Takes the oldest items that fit a batch, encoded as a local `CaptureBatch`, and their count and bytes.
    fn cut(&self) -> Option<(Vec<u8>, usize, usize)> {
        let mut s = self.lock();
        let (mut n, mut size, mut records) = (0, 0, 0);
        for item in s.items.iter().take(BATCH_ITEMS) {
            if n > 0 && (size + item.raw.len() > BATCH_BYTES || records + item.records > BATCH_RECORDS) {
                break;
            }
            (n, size, records) = (n + 1, size + item.raw.len(), records + item.records);
        }
        if n == 0 {
            return None;
        }
        s.waiting -= size;
        s.records -= records;
        let items: Vec<Item> = s.items.drain(..n).collect();
        drop(s);
        // A one-byte tag and at most three length bytes per item (1 MiB).
        let mut raw = Vec::with_capacity(size + 4 * n);
        for mut item in items {
            prost::encoding::bytes::encode(1, &item.raw, &mut raw);
            item.raw.zeroize();
        }
        Some((raw, n, size))
    }

    /// Releases a finished batch's bytes.
    fn release(&self, bytes: usize) {
        self.lock().bytes -= bytes;
    }

    /// Closes the queue and drops what it holds, returning the item count.
    fn close(&self) -> usize {
        let mut s = self.lock();
        s.closed = true;
        let items = std::mem::take(&mut s.items);
        s.bytes -= s.waiting;
        (s.waiting, s.records) = (0, 0);
        drop(s);
        let n = items.len();
        for mut item in items {
            item.raw.zeroize();
        }
        n
    }

    fn mark_closed(&self) {
        self.lock().closed = true;
    }
}

/// What the instance registers with.
pub(crate) struct Registration {
    pub key: Key,
    pub service: String,
    pub name: String,
    pub params: HashMap<String, String>,
    pub runtime: Runtime,
    /// The encoded `Redaction` every producer applies.
    pub redaction: Option<Zeroizing<Vec<u8>>>,
}

/// A request to stop: send what is queued until `deadline`, then report whether everything was sent.
pub(crate) struct Stop {
    pub deadline: Instant,
    pub done: Option<oneshot::Sender<bool>>,
}

/// Signing and sealing for one registration.
struct Instance {
    id: String,
    key: SigningKey,
    producer: Box<dyn Producer>,
}

/// A batch in flight: sent at least once, or about to be. Every retry sends the same bytes under the same
/// idempotency key, also from a newly registered instance, so that the platform stores it once.
struct Batch {
    /// The local `CaptureBatch`, erased after the first seal.
    raw: Zeroizing<Vec<u8>>,
    /// The gzipped `SealedBatch`, fixed across retries.
    body: Option<Vec<u8>>,
    key: String,
    items: usize,
    bytes: usize,
}

enum Outcome {
    /// Accepted, or refused and dropped.
    Finished,
    /// Unreachable or busy: back off, at least for the delay the platform asked for, and resend.
    RetryLater(Duration),
    /// The instance was refused: register again and resend.
    Reregister,
}

pub(crate) struct Worker {
    queue: Arc<Queue>,
    counters: Arc<Counters>,
    reg: Registration,
    instance_id: Arc<Mutex<Option<String>>>,
    http: reqwest::Client,
    instances_url: reqwest::Url,
    capture_url: reqwest::Url,
    /// The platform's clock minus the local one, in nanoseconds, from the `Date` of its answers.
    offset: AtomicI64,
    instance: Option<Instance>,
    batch: Option<Batch>,
}

/// Starts the worker on its own thread.
pub(crate) fn spawn(
    queue: Arc<Queue>,
    counters: Arc<Counters>,
    reg: Registration,
    instance_id: Arc<Mutex<Option<String>>>,
) -> std::io::Result<oneshot::Sender<Stop>> {
    let (tx, rx) = oneshot::channel();
    let base = reg.key.platform_url.clone();
    let join = |path: &str| {
        let mut u = base.clone();
        u.set_path(&format!("{}/{path}", base.path().trim_end_matches('/')));
        u
    };
    let (instances_url, capture_url) = (join("v1/instances"), join("v1/capture"));
    std::thread::Builder::new().name("ember".into()).spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!(target: "ember", error = %e, "cannot start the background runtime; not sending");
                Counters::add(&counters.unsent, queue.close());
                return;
            }
        };
        rt.block_on(async move {
            let http = match http_client() {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!(target: "ember", error = %e, "cannot build the HTTP client; not sending");
                    Counters::add(&counters.unsent, queue.close());
                    return;
                }
            };
            let w = Worker {
                queue,
                counters,
                reg,
                instance_id,
                http,
                instances_url,
                capture_url,
                offset: AtomicI64::new(0),
                instance: None,
                batch: None,
            };
            w.run(rx).await;
        });
    })?;
    Ok(tx)
}

/// An HTTP client with rustls and the ring provider configured here, so the service's own process-wide rustls
/// provider is neither required nor changed, and the operating system's certificate verifier. Signatures and data
/// are for the edge API only: redirects are never followed.
fn http_client() -> Result<reqwest::Client, Box<dyn std::error::Error>> {
    use rustls_platform_verifier::BuilderVerifierExt as _;
    // ring, like the Ember platform: it needs no CMake. Its missing post-quantum key exchange is rustls's reason for
    // the deprecation.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    Ok(reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PLATFORM_TIMEOUT)
        .user_agent(concat!("ember-rust/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

fn backoff(prev: Duration) -> Duration {
    (prev * 2).clamp(BACKOFF_MIN, BACKOFF_MAX)
}

/// A uniformly random duration below `d` (full jitter).
fn jitter(d: Duration) -> Duration {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    Duration::from_nanos(u64::from_le_bytes(b) % (d.as_nanos() as u64).max(1))
}

impl Worker {
    async fn run(mut self, mut stop: oneshot::Receiver<Stop>) {
        let (mut reg_backoff, mut next_reg) = (Duration::ZERO, Instant::now());
        let (mut send_backoff, mut retry_at) = (Duration::ZERO, None::<Instant>);
        loop {
            if self.instance.is_none() {
                tokio::select! {
                    _ = tokio::time::sleep_until(next_reg.into()) => {}
                    s = &mut stop => return self.finish(s.ok()).await,
                }
                let attempt = tokio::select! {
                    r = self.register() => r,
                    s = &mut stop => return self.finish(s.ok()).await,
                };
                match attempt {
                    Ok(None) => return self.refuse_redaction(),
                    Ok(Some(inst)) => {
                        tracing::info!(target: "ember", instance = %inst.id, name = %self.reg.name,
                            credential = %self.reg.key.credential, "instance registered");
                        *self.instance_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(inst.id.clone());
                        self.instance = Some(inst);
                        (reg_backoff, next_reg) = (Duration::ZERO, Instant::now() + BACKOFF_MIN);
                    }
                    Err(e) => {
                        reg_backoff = backoff(reg_backoff);
                        next_reg = Instant::now() + reg_backoff;
                        Counters::add(&self.counters.errors, 1);
                        tracing::error!(target: "ember", error = %e, retry_in = ?reg_backoff,
                            "instance registration failed; retrying");
                        continue;
                    }
                }
            }
            if self.batch.is_none() && self.queue.due().is_some_and(|d| d <= Instant::now()) {
                self.cut();
            }
            if self.batch.is_some() && retry_at.is_none_or(|t| t <= Instant::now()) {
                retry_at = None;
                match self.send().await {
                    Outcome::Finished => send_backoff = Duration::ZERO,
                    Outcome::RetryLater(after) => {
                        send_backoff = backoff(send_backoff);
                        retry_at = Some(Instant::now() + jitter(send_backoff).max(after));
                    }
                    Outcome::Reregister => self.drop_instance(),
                }
                continue;
            }
            let due = if self.batch.is_none() { self.queue.due() } else { None };
            let timer = retry_at.or(due);
            tokio::select! {
                _ = self.queue.wake.notified() => {}
                _ = tokio::time::sleep_until(timer.unwrap_or(Instant::now()).into()), if timer.is_some() => {}
                s = &mut stop => return self.finish(s.ok()).await,
            }
        }
    }

    fn cut(&mut self) {
        if let Some((raw, items, bytes)) = self.queue.cut() {
            self.batch = Some(Batch { raw: Zeroizing::new(raw), body: None, key: crate::request_id(), items, bytes });
        }
    }

    fn finish_batch(&mut self) {
        if let Some(b) = self.batch.take() {
            self.queue.release(b.bytes);
        }
    }

    /// Drops everything and sends nothing more: no registration can make the settings valid.
    fn refuse_redaction(mut self) {
        let items = self.queue.close() + self.batch.take().map_or(0, |b| b.items);
        Counters::add(&self.counters.errors, 1);
        Counters::add(&self.counters.unsent, items);
        tracing::error!(target: "ember", items,
            "redaction settings refused; not sending: check EMBER_REDACT (Config::redact) and EMBER_IDENTITY_KEY \
             (Config::identity_key), then restart");
    }

    /// Forgets the instance after a refusal or a trap; the worker registers again with a new instance key.
    fn drop_instance(&mut self) {
        self.instance = None;
        *self.instance_id.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Time by the platform's clock, as far as its answers tell.
    fn now(&self) -> SystemTime {
        let offset = self.offset.load(Ordering::Relaxed);
        let d = Duration::from_nanos(offset.unsigned_abs());
        if offset >= 0 { SystemTime::now() + d } else { SystemTime::now() - d }
    }

    fn unix_now(&self) -> i64 {
        self.now().duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
    }

    /// Sends `req` and corrects the clock by the `Date` of the answer when it lies more than the slack away.
    async fn exchange(&self, req: reqwest::RequestBuilder) -> reqwest::Result<reqwest::Response> {
        let resp = req.send().await?;
        let date = resp.headers().get(http::header::DATE).and_then(|v| v.to_str().ok());
        if let Some(date) = date.and_then(|d| httpdate::parse_http_date(d).ok()) {
            let local = SystemTime::now();
            let off = |t: SystemTime, from: SystemTime| match t.duration_since(from) {
                Ok(d) => d.as_nanos() as i64,
                Err(e) => -(e.duration().as_nanos() as i64),
            };
            if off(date, self.now()).unsigned_abs() > CLOCK_SLACK.as_nanos() as u64 {
                let offset = off(date, local);
                self.offset.store(offset, Ordering::Relaxed);
                tracing::warn!(target: "ember", offset_s = offset / 1_000_000_000,
                    "local clock differs from the platform's; signing by the platform's");
            }
        }
        Ok(resp)
    }

    /// Registers the instance (`POST /v1/instances`) with a new instance key. `None` when edge-core refuses the
    /// redaction settings.
    async fn register(&self) -> Result<Option<Instance>, String> {
        let mut params = self.reg.params.clone();
        if !params.contains_key("ip")
            && let Some(ip) = self.local_ip().await
        {
            params.insert("ip".into(), ip);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|_| "no entropy for the instance key")?;
        let key = SigningKey::from_bytes(&seed);
        let body = pb::InstanceRegistration {
            node: self.reg.service.clone(),
            kind: "service".into(),
            addresses: Vec::new(),
            name: self.reg.name.clone(),
            params,
            credential: self.reg.key.credential.clone(),
            public_key: key.verifying_key().to_bytes().to_vec(),
        }
        .encode_to_vec();
        let mut req = self
            .http
            .post(self.instances_url.clone())
            .header(http::header::CONTENT_TYPE, PROTOBUF)
            .header(http::header::ACCEPT_ENCODING, "identity");
        match &self.reg.key.enrollment {
            Enrollment::Key(enrollment) => {
                let s = sign::sign(
                    self.instances_url.path(),
                    &body,
                    None,
                    &self.reg.key.credential,
                    enrollment,
                    self.unix_now(),
                );
                req = req
                    .header("content-digest", s.content_digest)
                    .header("signature-input", s.signature_input)
                    .header("signature", s.signature);
            }
            Enrollment::Federated(token) => {
                let token = token.as_ref().ok_or("no enrollment token source")?;
                let token = Zeroizing::new(token().map_err(|_| "could not obtain an enrollment token")?);
                if token.is_empty()
                    || token.len() > MAX_ENROLLMENT_TOKEN
                    || token.bytes().any(|c| !(b'!'..=b'~').contains(&c))
                {
                    return Err(format!("enrollment token is not 1-{MAX_ENROLLMENT_TOKEN} bytes of visible ASCII"));
                }
                req = req.header(http::header::AUTHORIZATION, format!("Bearer {}", token.as_str()));
            }
        }
        let mut resp = self.exchange(req.body(body)).await.map_err(|_| "registration request failed")?;
        if resp.status() != http::StatusCode::CREATED {
            return Err(format!("status {}", resp.status().as_u16()));
        }
        // The answer holds a tenant secret: read it into one bounded allocation, erase it, never log it.
        let mut raw = Zeroizing::new(Vec::with_capacity(4096));
        while let Some(chunk) = resp.chunk().await.map_err(|_| "unreadable registration response")? {
            if raw.len() + chunk.len() > MAX_REGISTERED {
                return Err("oversized registration response".into());
            }
            raw.extend_from_slice(&chunk);
        }
        let mut r = pb::InstanceRegistered::decode(raw.as_slice()).map_err(|_| "invalid registration response")?;
        r.hash_key.zeroize();
        if !valid_uuid(&r.id) || !valid_uuid(&r.node_id) {
            return Err("invalid registration response".into());
        }
        match producer::new(self.reg.runtime, &raw, self.reg.redaction.as_ref().map(|r| r.as_slice())) {
            Ok(producer) => Ok(Some(Instance { id: r.id, key, producer })),
            Err(NewError::Registration) => Err("invalid registration sealing parameters".into()),
            Err(NewError::Redaction) => Ok(None),
        }
    }

    /// The local address of the route to the platform, canonical; connecting a UDP socket sends nothing.
    async fn local_ip(&self) -> Option<String> {
        let url = &self.reg.key.platform_url;
        let host = url.host_str()?.trim_start_matches('[').trim_end_matches(']');
        let port = url.port_or_known_default()?;
        let addr = tokio::net::lookup_host((host, port)).await.ok()?.next()?;
        let bind: std::net::SocketAddr = if addr.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
        let sock = tokio::net::UdpSocket::bind(bind).await.ok()?;
        sock.connect(addr).await.ok()?;
        let ip = crate::instance::canonical_ip(sock.local_addr().ok()?.ip());
        (!ip.is_unspecified()).then(|| ip.to_string())
    }

    /// Posts the batch in flight, signed by the current instance.
    async fn send(&mut self) -> Outcome {
        let (Some(b), Some(inst)) = (self.batch.as_mut(), self.instance.as_mut()) else { return Outcome::Finished };
        if b.body.is_none() {
            let mut gz = flate2::write::GzEncoder::new(Vec::with_capacity(b.raw.len() / 2), flate2::Compression::default());
            let sealed = inst.producer.seal(&b.raw, &mut gz);
            let body = sealed.and_then(|()| gz.finish().map_err(|_| SealError::Refused));
            b.raw.zeroize();
            match body {
                Ok(body) => b.body = Some(body),
                Err(e) => {
                    let items = b.items;
                    Counters::add(&self.counters.errors, 1);
                    Counters::add(&self.counters.unsent, items);
                    tracing::error!(target: "ember", items, "could not seal capture batch; dropped");
                    self.finish_batch();
                    if e == SealError::Trap {
                        self.drop_instance();
                    }
                    return Outcome::Finished;
                }
            }
        }
        let (b, inst) = (self.batch.as_ref().unwrap(), self.instance.as_ref().unwrap());
        let body = b.body.clone().unwrap_or_default();
        let s = sign::sign(self.capture_url.path(), &body, Some(&b.key), &inst.id, &inst.key, self.unix_now());
        let req = self
            .http
            .post(self.capture_url.clone())
            .header(http::header::CONTENT_TYPE, PROTOBUF)
            .header(http::header::CONTENT_ENCODING, "gzip")
            .header("idempotency-key", &b.key)
            .header("content-digest", s.content_digest)
            .header("signature-input", s.signature_input)
            .header("signature", s.signature)
            .body(body);
        let (items, instance) = (b.items, inst.id.clone());
        let resp = match self.exchange(req).await {
            Ok(r) => r,
            Err(e) => {
                Counters::add(&self.counters.errors, 1);
                tracing::warn!(target: "ember", items, error = %e.without_url(), "capture delivery failed; retrying");
                return Outcome::RetryLater(Duration::ZERO);
            }
        };
        let status = resp.status().as_u16();
        let retry_after = resp.headers().get(http::header::RETRY_AFTER).and_then(|v| v.to_str().ok()).map(str::to_owned);
        // Error bodies may echo captured data: never log them.
        drop(resp);
        match status {
            200..=299 => {
                Counters::add(&self.counters.sent, items);
                tracing::debug!(target: "ember", items, "capture sent");
            }
            401 => {
                Counters::add(&self.counters.errors, 1);
                tracing::warn!(target: "ember", items, %instance,
                    "platform refused the instance; resending after registering again");
                return Outcome::Reregister;
            }
            429 | 500.. => {
                Counters::add(&self.counters.errors, 1);
                let after = retry_after.as_deref().map_or(Duration::ZERO, |v| self.retry_after(v));
                tracing::warn!(target: "ember", items, status, retry_after = ?after, "platform busy; retrying");
                return Outcome::RetryLater(after);
            }
            400..=499 => {
                Counters::add(&self.counters.refused, items);
                tracing::error!(target: "ember", items, status, "platform refused a capture batch; dropped");
            }
            _ => {
                Counters::add(&self.counters.errors, 1);
                tracing::warn!(target: "ember", items, status, "unexpected capture answer; retrying");
                return Outcome::RetryLater(Duration::ZERO);
            }
        }
        self.finish_batch();
        Outcome::Finished
    }

    /// A `Retry-After` value, seconds or an HTTP date by the platform's clock.
    fn retry_after(&self, v: &str) -> Duration {
        if let Ok(n) = v.trim().parse::<u32>() {
            return Duration::from_secs(n.into());
        }
        httpdate::parse_http_date(v).ok().and_then(|t| t.duration_since(self.now()).ok()).unwrap_or_default()
    }

    /// Sends the batch in flight and then every queued item once, until the stop's deadline, and drops (counting)
    /// what could not be sent, also when the instance is not registered. Without a stop request (the client was
    /// dropped) nothing more is sent.
    async fn finish(mut self, stop: Option<Stop>) {
        self.queue.mark_closed();
        let deadline = stop.as_ref().map_or_else(Instant::now, |s| s.deadline);
        let _ = tokio::time::timeout_at(deadline.into(), async {
            while self.instance.is_some() && (self.batch.is_some() || { self.cut(); self.batch.is_some() }) {
                match self.send().await {
                    Outcome::Finished => {}
                    _ => break,
                }
            }
        })
        .await;
        let mut n = self.queue.close();
        if let Some(b) = &self.batch {
            n += b.items;
            self.finish_batch();
        }
        if n > 0 {
            Counters::add(&self.counters.unsent, n);
            tracing::warn!(target: "ember", items = n,
                "platform unreachable or instance not registered on close; dropped");
        }
        self.drop_instance();
        if let Some(done) = stop.and_then(|s| s.done) {
            let _ = done.send(n == 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn queue(max: usize) -> Queue {
        Queue::new(max, Arc::default())
    }

    #[test]
    fn enqueue_bounds() {
        let q = queue(10);
        q.enqueue(vec![1; 6], 1);
        q.enqueue(vec![2; 6], 1);
        q.enqueue(vec![0; MAX_ITEM_BYTES + 1], 1);
        assert_eq!(q.counters.full.load(Ordering::Relaxed), 1);
        assert_eq!(q.counters.oversize.load(Ordering::Relaxed), 1);
        let (raw, n, bytes) = q.cut().unwrap();
        assert_eq!((n, bytes, raw), (1, 6, [&[10, 6][..], &[1; 6]].concat()));
        // The batch in flight still holds its bytes until released.
        q.enqueue(vec![3; 6], 1);
        assert_eq!(q.counters.full.load(Ordering::Relaxed), 2);
        q.release(bytes);
        q.enqueue(vec![3; 6], 1);
        assert_eq!(q.close(), 1);
        q.enqueue(vec![4; 1], 1);
        assert_eq!(q.counters.unsent.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cut_respects_records() {
        let q = queue(1 << 20);
        q.enqueue(vec![1; 4], BATCH_RECORDS - 1);
        q.enqueue(vec![2; 4], 2);
        assert!(q.due().unwrap() <= Instant::now());
        let (_, n, _) = q.cut().unwrap();
        assert_eq!(n, 1);
        let (_, n, _) = q.cut().unwrap();
        assert_eq!(n, 1);
        assert!(q.cut().is_none());
    }
}
