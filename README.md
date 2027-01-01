# Ember for Rust

Capture HTTP requests with a tower layer (axum, hyper) or actix-web middleware and send OpenTelemetry spans through
the same client. A background thread seals evidence locally with the same edge-core module as the Go and Node.js
SDKs and uploads signed batches. No agent or collector is required. A full queue drops telemetry, not requests.

Cannot change the service? [ember-envoy](https://github.com/cloudproud/ember.envoy) captures its requests from an Envoy in front of it.

## Install

Add the SDK to your service with Rust 1.88 or newer:

```toml
[dependencies]
ember = { git = "https://github.com/cloudproud/ember.rs", tag = "v0.10.0", features = ["axum"] }
```

The sealing module is embedded: builds need no protoc, CMake or downloads.

| Feature | Default | Adds |
|---|---|---|
| `compiler` | yes | wasmtime's Cranelift compiler for sealing (see "Choose a runtime"). |
| `tower` | yes | `ember::tower::Layer` for tower-based HTTP servers (axum, hyper). |
| `axum` | | Route templates, path parameters and peer addresses from axum. Implies `tower`. |
| `actix-web` | | `ember::actix::Middleware` for actix-web 4. |
| `opentelemetry` | | `ember::SpanExporter`, and trace ids of the active OpenTelemetry span on captured requests. |

## Capture requests

Create one client per process, add its middleware and close it on shutdown. `Client::from_env` reads:

- `EMBER_SERVICE`: the service node name, such as `shop`.
- `EMBER_KEY`: the complete `emberkey1_…` connection key, or `EMBER_KEY_FILE`: a private file holding it.
- `EMBER_API_URL` (optional): the edge API URL, such as `https://edge.lab.ember.cloudproud.io`, in place of the
  key's. `Config::api_url` takes precedence. It follows the key URL's rules; an invalid one is an error.
- `EMBER_TRUSTED_PROXIES` (optional): comma-separated networks of your load balancers, such as `10.0.0.0/8`.
- `EMBER_JA4_HEADER` (optional): the header in which those load balancers give the client's JA4 digest; see "Client
  fingerprint".
- `EMBER_REDACT` and `EMBER_IDENTITY_KEY` or `EMBER_IDENTITY_KEY_FILE` (optional): see "Redact values".

Without a key the client forwards nothing, so the same binary runs unchanged where Ember is not configured. Only
an invalid configuration is an error; an unreachable or refusing platform is logged (`tracing`, target `ember`) and
counted, never returned to a request.

### axum

```rust
use std::{net::SocketAddr, time::Duration};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ember = ember::Client::from_env()?;
    let app = axum::Router::new()
        .route("/orders/{id}", axum::routing::get(|| async { "order" }))
        .layer(ember.layer());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async { tokio::signal::ctrl_c().await.unwrap() })
        .await?;
    ember.close(Duration::from_secs(5)).await?;
    Ok(())
}
```

Add the layer with `Router::layer`, not `route_layer`, so unmatched requests (scanners, probes) are captured too.
`into_make_service_with_connect_info` supplies the peer address; without it events carry no client address. Other
tower servers can insert an `ember::tower::PeerAddr` request extension instead; without axum the raw path is the
operation.

### actix-web

```rust
let ember = ember::Client::from_env()?;
let server = {
    let ember = ember.clone();
    actix_web::HttpServer::new(move || actix_web::App::new().wrap(ember.actix()).service(orders))
};
server.bind(("0.0.0.0", 8080))?.run().await?;
ember.close(std::time::Duration::from_secs(5)).await?;
```

### Principals and actors

Call `ember::set_principal(user_id)` from a handler or authentication middleware inside the Ember middleware: the
event carries it and reports carry its keyed hash. `Config::actor` names the service's actor key
(`Actor::client_address()`, `Actor::header("x-api-key")`, `Actor::cookie("session")` or `Actor::func(…)`), and
`ember::set_actor` replaces it for one request. Both are task-local: call them in the request's task, not in tasks
it spawns.

```rust
let config = ember::Config::from_env()?
    .actor(ember::Actor::header("x-api-key"))
    .instance_param("deployment", env!("CARGO_PKG_VERSION"));
let ember = ember::Client::new(config)?;
```

### Client fingerprint

A scanner that changes its address often keeps its software. Each event therefore says what the client's software shows
of itself, and the platform compares keyed hashes of these values:

| Key | Value | Sent by |
|---|---|---|
| `http.headers` | the names of the request's headers in the order received, without those that vary per request or that a proxy adds | tower, axum, hyper. Not actix-web, which does not keep the order. |
| `tls.ja4` | the [JA4](https://github.com/FoxIO-LLC/ja4) digest of the client's TLS handshake | all, with `EMBER_JA4_HEADER` or `Config::ja4_header` |

The user agent is already among the headers. The SDK does not see the TLS handshake: a proxy that ends TLS must give the
digest in a header, and must overwrite what a client sends under that name. It counts only from a peer inside
`EMBER_TRUSTED_PROXIES`.

Add what else you know of the client's software with `ember::set_fingerprint("app.version", version)`, task-local like
`set_principal`. The last call of a key wins. Never name a person or a session with it. A request holds at most 32 pairs.

To send no fingerprint, redact it, the user agent included: `EMBER_REDACT="fingerprint, header.user-agent"`.

## Who may do what

To learn which roles normally do something and whose records they touch, Ember needs the signed-in person and
the database's answers. A principal alone, SQL spans or a permission log can't tell it that. Ember compares
successful requests on matched routes. It never grants or denies access. Keep your service's own checks in place.

Inside the middleware, give `set_person` the columns authentication loaded. Use the database `id`, not a value
from the request. Keep role, group and foreign-key columns under their own names. Record a permission if your
service checks it, with its actual result. The name and table are readable: use constants, never a person's
name, a record id or other data. Pass `""` when there is no table.

```rust
ember::set_person(&[("id", user.id.into()), ("role", (&user.role).into())]);
let allowed = policy.can_list_orders(&user);
ember::claim("orders.list", allowed, "orders");
```

At the driver boundary, call `record_statement` after each successful query, including those before `set_person`.
Pass SQL with placeholders, the values you bound and the first rows in column order. For example, after a lookup
by user id found one membership:

```rust
ember::record_statement(ember::Statement {
    text: "SELECT team_id FROM memberships WHERE user_id = $1",
    bound: &[user.id.into()],
    columns: &["team_id"],
    rows: &[&[team_id.into()]],
    ..Default::default()
});
```

Report an empty lookup too (`rows: &[]`, `count: 0`). A lookup that found no membership differs from a request
that didn't look. Include the `team_id` on orders as well: the platform can then learn which orders belong to the
person's teams, even across requests. For changes, pass the affected count and any `RETURNING` rows:

```rust
ember::record_statement(ember::Statement {
    text: "UPDATE orders SET state = :state WHERE id = :id",
    names: &["state", "id"],
    bound: &["paid".into(), order_id.into()],
    count: affected,
    ..Default::default()
});
```

- Set `mysql: true` for MySQL or MariaDB. Omit `names` for positional values. Preserve duplicate column labels;
  if your driver merged them, leave the rows out and set `partial: true`. Pass the total `count` for a longer
  result. Use `Value::Null` for SQL NULL, `Value::Other` for amounts, dates and binary or structured values.
- The last `set_person` wins. `&[]` clears it. An integer, UUID or nonempty text `id` up to 256 bytes supplies
  the principal unless `set_principal` set a nonempty one. Use the same stable principal across requests.
  Relationship comparisons need an `id` that's a positive number or a key such as a UUID.
- axum and actix-web provide the matched route. Other tower routers can insert
  `ember::tower::MatchedRoute("/orders/{id}")` before the layer. With `Client::begin`, set `RequestHead::route`
  and use `Exchange::access()` and `Exchange::set_principal`.
- For a spawned task, take `ember::access()` in the request and move the returned `Option<Access>` into the task.
  The handle has the same three methods. Join before responding: it doesn't keep the request alive.
- `EMBER_ACCESS=false` or `Config::access(false)` disables all three calls, including the principal fallback.
  `set_principal` still works. `EMBER_FRAMEWORK_TABLES=session,sessions` ignores those tables by default.
  Replace the list with comma-separated names or `Config::framework_tables(["sessions", "jobs"])`.
- Capture is bounded to 64 KiB, 64 statements (48 reads), 12 rows and 1,024 bindings per statement, and 32
  distinct claims per request. Changes get room first. The producer uses up to 32 traits of the person.

The embedded producer removes access before sealing. Neither SQL nor raw rows from these calls leave the
process. Observations contain names, forms, keyed hashes and which references agree. Secret columns are hidden
by default. Use `EMBER_REDACT="access.who.internal, access.orders.note"` to hide more; the person's own columns
need separate rules. `access` hides the entire observation of access. An identity key also protects access
hashes, separately from the principal. The principal is part of the HTTP event: without an identity key it is
sealed as supplied. The development recorder omits access but writes the principal and HTTP data unredacted.

Run the [axum and SQLite example](examples/access.rs) from this repository without a key or network connection:

```sh
cargo run --example access --features axum
```

## Export spans

With the `opentelemetry` feature, give the tracer provider Ember's exporter and put a SERVER span around the Ember
middleware. The platform learns from each request's trace: its SERVER span and the calls below it.

### axum

With `opentelemetry` and `opentelemetry_sdk` 0.33, `opentelemetry-http` 0.33, `tracing-opentelemetry` 0.34,
`tracing-subscriber` 0.3 and `tower-http` 0.7 (feature `trace`):

```rust
use opentelemetry::{global, trace::TracerProvider as _};
use opentelemetry_http::HeaderExtractor;
use opentelemetry_sdk::{propagation::TraceContextPropagator, trace::{Sampler, SdkTracerProvider}};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use tracing_subscriber::prelude::*;

global::set_text_map_propagator(TraceContextPropagator::new());
let provider = SdkTracerProvider::builder()
    .with_sampler(Sampler::AlwaysOn)
    .with_batch_exporter(ember.span_exporter())
    .build();
tracing_subscriber::registry()
    .with(tracing_opentelemetry::layer().with_tracer(provider.tracer("shop")))
    .init();

let trace = tower_http::trace::TraceLayer::new_for_http().make_span_with(|req: &axum::extract::Request| {
    let span = tracing::info_span!("request", otel.kind = "server", http.request.method = %req.method());
    let _ = span.set_parent(global::get_text_map_propagator(|p| p.extract(&HeaderExtractor(req.headers()))));
    span
});
let app = app.layer(ember.layer()).layer(trace); // The last layer is the outermost.
```

OpenTelemetry's default sampler follows the caller's `traceparent`, so it drops the spans of requests a caller did
not sample; `AlwaysOn` keeps them.

### actix-web

`opentelemetry-instrumentation-actix-web` 0.25 starts the SERVER span. Set the propagator, the provider and the
subscriber as above, then call `global::set_tracer_provider(provider.clone())`:

```rust
App::new().service(orders)
    .wrap(ember.actix())
    .wrap(opentelemetry_instrumentation_actix_web::RequestTracing::new()) // The last wrap is the outermost.
```

### What the middleware adds

The request's event carries the ids of the active span, which join it to its trace. The span gets the matched route
template as `http.route`, in the form of the event's operation; without a matched route it gets none. The platform
drops traces without a route. Without an active span the event takes the trace id of a valid `traceparent` header.

The Rust OpenTelemetry SDK keeps both values when tracing middleware sets `http.route` as well. Ember's exporter
sends the last one. If you send spans to Ember through an OpenTelemetry collector instead, leave `http.route` to the
Ember middleware: the platform ignores a repeated attribute.

### Database and HTTP calls

Most Rust database and HTTP clients start no spans of their own. Wrap calls in CLIENT spans, and give a spawned task
its span (or `in_current_span`), so that its work keeps its parent:

```rust
use tracing::Instrument as _;

let span = tracing::info_span!("query", otel.kind = "client", db.system.name = "postgresql",
    db.operation.name = "SELECT", db.namespace = "shop", server.address = "db.internal", server.port = 5432);
let order = load_order(id).instrument(span).await?;

let span = tracing::info_span!("charge", otel.kind = "client", http.request.method = "POST", url.scheme = "https",
    server.address = "pay.example.com", server.port = 443);
tokio::spawn(charge(order).instrument(span)); // A span created here has the current span as its parent.
```

A `tracing::error!` inside a span marks it as failed. Span names must be constant: put ids and URLs in attributes.

For a PostgreSQL, MySQL or MariaDB CLIENT span, set `db.system.name` to `postgresql`, `mysql` or `mariadb`.
If your instrumentation supplies `db.query.text`, Ember replaces literals with `?` in `db.query.template` and
fills in a missing `db.operation.name` from a recognized command. Ember also accepts the older `db.system`,
`db.statement`, `db.operation` and `db.name` attributes.

Before queuing these spans, Ember removes the original SQL and `db.query.parameter.*`, even when it can't make
a template. It skips statements over 8,192 UTF-8 bytes rather than cutting them short. Templates retain identifiers
such as table names. To omit them, set `EMBER_REDACT=span.db.query.template`. A rule that redacts the source
statement also prevents Ember from deriving a template.

Include `db.namespace`, `server.address`, `server.port`, `db.connection.id`, `db.response.returned_rows` or
`db.response.affected_rows` when your driver reports them. Ember doesn't query the database or infer row counts.

### Background jobs

Work outside a request, such as a queue consumer, a command or a scheduled task, is learned like a request when its
outermost span has kind CONSUMER or INTERNAL and names the job in `ember.job`:

```rust
let span = tracing::info_span!(parent: None, "job", otel.kind = "consumer", ember.job = "invoices.close");
close_invoices().instrument(span).await;
```

The name is 1 to 128 characters of `A-Z a-z 0-9 _ . / { } : * $ [ ] -`. Use a constant, never an id or an argument:
the platform stores it readable. `parent: None` makes the job a trace of its own; under a local parent span it counts
as part of that request or job.

To connect consumed messages to their publisher, send the trace context with the message and make it the consumer
span's remote parent. The job is still learned on its own:

```rust
use std::collections::HashMap;

// Publisher
let span = tracing::info_span!("publish", otel.kind = "producer");
let mut headers = HashMap::<String, String>::new();
global::get_text_map_propagator(|p| p.inject_context(&span.context(), &mut headers));
queue.publish(headers, payload).instrument(span).await?;

// Consumer
let span = tracing::info_span!(parent: None, "process", otel.kind = "consumer", ember.job = "invoices.send");
let _ = span.set_parent(global::get_text_map_propagator(|p| p.extract(&message.headers)));
send_invoice(message).instrument(span).await;
```

On shutdown, call `provider.shutdown()` before `ember.close`, so that the last spans are sent. Exports over 1 MiB or
4096 spans are split; a single span over 1 MiB is dropped and counted.

## Redact values

Values under a secret name are replaced by `[redacted]` before anything is sealed, without any setting. In any case,
a name is secret when it contains

- `pass`, `pwd`, `secret`, `token`, `authorization`, `cookie`, `session`, `credential`, `signature`, `jwt`, `csrf`,
  `xsrf`, `cvv` or `x-auth`;
- `api key`, `private key`, `access key`, `signing key` or `encryption key`, written with `_`, `-` or nothing between;
- the word `otp`, `totp`, `cvc` or `sig`, as in `otpCode` but not in `design`.

This covers query, path and form fields, headers, JSON at any depth (`{"token":{"value":"…"}}` too) and the attributes
of spans, their events and links, resources and scopes. Inside other values it covers the password of a URL,
`name=value` with a secret name (`?token=…`, connection strings), secret fields of JSON in a string, and secret
literals in the SQL of `db.query.text`.

Two settings remove more, on Ember's own thread, before anything is hashed or sealed:

| Environment | `Config` | Meaning |
|---|---|---|
| `EMBER_REDACT` | `redact` | Rules that name values to redact, separated by commas or whitespace. |
| `EMBER_IDENTITY_KEY`, or `EMBER_IDENTITY_KEY_FILE` | `identity_key` | Your secret HMAC key for identities, 32 to 1024 bytes. |

```sh
EMBER_REDACT="query.*, !query.limit, header.referer, body.**.email"
```

A rule is a path: `query.q`, `header.referer`, `path.id`, `body.user.email`, or `span.url.full` for a span attribute.
`*` matches any characters and `**.` any number of path segments. `!` keeps what a rule matches, also a secret field.
The last matching rule wins. `docs/contract.md`, "Redaction", specifies the rules.

Name what else is secret in your service. A field called `value` says nothing by itself and stays; name it by its path:

```rust
let config = ember::Config::from_env()?.redact("body.card.value, query.voucher, header.referer");
```

These stay unless a rule names them:

- Secrets under other names, such as `auth`, `pin`, `code` or `card_number`, and pairs such as
  `{"name":"password","value":"…"}` (`body.value`).
- Secrets in text without their name before them, such as `Bearer …` in `event.exception.message`, or in the path of a
  URL (`header.referer`, `span.url.full`, `span.url.path`).
- Outside the SQL CLIENT spans described above, literals without a column name, such as `INSERT INTO users VALUES
  ('…')` (`span.db.query.text`).
- Text, XML and other bodies without fields. The rule `body` removes bodies entirely.

Routes, operations, field names and span names are never redacted: keep secrets out of them. Without a matched route
the operation holds the request's path as it is. A rule also removes the value from what the platform learns, so
redact only what you need to.

With an identity key, principals, actors and client addresses become keyed hashes before sealing, and headers that
carry a client address are redacted. Ember never receives the key, so only you can tell whom a hash stands for:
`printf %s user:42 | openssl dgst -sha256 -hmac "$KEY"`. A new key makes every identity new. Without one they are sealed
as they are, so set it when `Config::actor` reads a credential, such as an API key or a session cookie.

`Config` takes precedence over the environment. An unusable identity key is an error at startup. Rules are checked in
the background: with invalid ones the client logs an error and sends nothing, and the service keeps working.

## What gets sent

Each request becomes an event as `docs/contract.md`, "HTTP mapping", specifies: the route template, path parameters,
query, headers, the request body prefix (64 KiB by default, `Config::max_body_bytes`), the response status and size,
the time until the response was complete, and the client's fingerprint. A request without a matched route is sent
under its path, which shows what a scanner tries. `Authorization` and `Cookie` header values are replaced by their
length before anything is queued, and secret fields and what you chose under "Redact values" by `[redacted]` before
anything is sealed. Bodies with a declared `Content-Length` are read up to the capture limit before the handler runs
and replayed to it; streamed bodies are tapped as the handler reads them. `X-Request-Id` is propagated, or generated
and set on the request and the response. Nothing else about a request changes. A handler that panics is captured
with status 500, and the panic continues. A request the client abandons before the response starts produces no
event.

Events follow Ember's operation standard 1.0 with full capture: an operation is the method and the route template,
including the prefix of `Router::nest` or `web::scope`. Without a matched route, the request path is the route.

The background thread extracts observations, keyed hashes and redacted spans locally, seals the redacted records
with the tenant's public key and sends them only as signed batches to `/v1/capture`. There is no plaintext
fallback: a sealing failure drops the batch. The queue holds 8 MiB by default (`Config::queue_bytes`); a full queue
drops new items. Retries resend the same sealed bytes under the same idempotency key. `Client::stats()` reports
items sent, refused, dropped and unsent. `Client::close` gives what is queued one attempt; dropping the last client
handle stops without sending. Leave `Config::recorder` unset in production: it writes events without redaction.

## Upgrade to v0.10.0

Upgrade the platform to accept runtime v0.11.0 first. Both sealing engines check that the embedded producer
understands access before accepting a batch. No separate runtime install or database library is required.
Until you call `set_person`, no access is sent.

## Upgrade to v0.8.0

- Events now hold the client's fingerprint and the request's duration. The platform must accept runtime v0.8.0 first.
- To keep the fingerprint out, set the redaction rules under "Client fingerprint" before you upgrade.
- `RequestHead` has two new fields, for callers of `Client::begin`: `header_order` and `ja4`.

## Choose a runtime

`Config::runtime` selects how the client runs the sealing module. Both run the same extraction, redaction and
sealing code, on Ember's own thread, never on the request path.

| Value | Sealing (one core) | Smoke binary, stripped | When to use it |
|---|---|---|---|
| `Runtime::Compiler` (default with `compiler`) | about 20,000 events/s | 17.4 MB | Production services. Compiles once per process, in the background, in about half a second. |
| `Runtime::Interpreter` | about 1,400 events/s | 8.0 MB | Low traffic, small binaries, hosts that forbid generated code, or targets Cranelift does not support. |

To build without the compiler: `ember = { …, default-features = false, features = ["axum"] }`. Each registration
gets its own WebAssembly memory, erased when the instance is dropped. The compiler resolves to wasmtime 38 through
52, whichever your toolchain supports.

## Smoke test

With a disposable service and a private key file, from this repository:

```sh
EMBER_SERVICE=shop EMBER_KEY_FILE=/etc/ember/shop.key make smoke
```

It sends one synthetic request and waits until the platform accepts it.

## Development

`make lint test` runs clippy for both runtimes, the contract vectors (connection keys, signatures, the HTTP mapping,
access, redaction) and end-to-end tests against a local edge API that check registration, signatures, sealed evidence,
redaction, retries and re-registration.

The embedded edge-core and SQL WebAssembly modules, the generated protobuf types and the vectors come from the
[Ember runtime](https://github.com/cloudproud/ember.runtime/releases) pinned by `runtime.version` and
`runtime.sha256`. To update them, run `make runtime-update VERSION=vX.Y.Z` with Cosign installed, then `make core`,
and commit the pins and inputs together. `make check-runtime` fails when they differ. Set `RUNTIME_SOURCE` to the
absolute path of a local release directory to use its files instead of downloading them.

Pushing a `vX.Y.Z` tag that matches the crate's version tests and creates the GitHub release.
