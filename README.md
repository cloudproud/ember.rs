# Ember for Rust

Capture HTTP requests with a tower layer (axum, hyper) or actix-web middleware and send OpenTelemetry spans through
the same client. A background thread seals evidence locally with the same edge-core module as the Go and Node.js
SDKs and uploads signed batches. No agent or collector is required. A full queue drops telemetry, not requests.

## Install

Add the SDK to your service with Rust 1.88 or newer:

```toml
[dependencies]
ember = { git = "https://github.com/cloudproud/ember.rs", tag = "v0.1.0", features = ["axum"] }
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

## Export spans

With the `opentelemetry` feature, give the tracer provider Ember's exporter. With `tracing`, bridge through
`tracing-opentelemetry` as usual:

```rust
let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
    .with_batch_exporter(ember.span_exporter())
    .build();
```

Put the server span around the Ember middleware so that `opentelemetry::Context::current()` holds it while the
middleware runs: the event then carries that span's ids, which join it to the span on the platform. Otherwise the
event takes the trace id of a valid `traceparent` header. Exports over 1 MiB or 4096 spans are dropped and counted.

## What gets sent

Each request becomes an event as `docs/contract.md`, "HTTP mapping", specifies: the route template, path parameters,
query, headers, the request body prefix (64 KiB by default, `Config::max_body_bytes`) and the response status and
size. `Authorization` and `Cookie` header values are replaced by their length before anything is queued. Bodies with
a declared `Content-Length` are read up to the capture limit before the handler runs and replayed to it; streamed
bodies are tapped as the handler reads them. `X-Request-Id` is propagated, or generated and set on the request and
the response. Nothing else about a request changes.

The background thread extracts observations, keyed hashes and redacted spans locally, seals the original records
with the tenant's public key and sends them only as signed batches to `/v1/capture`. There is no plaintext
fallback: a sealing failure drops the batch. The queue holds 8 MiB by default (`Config::queue_bytes`); a full queue
drops new items. Retries resend the same sealed bytes under the same idempotency key. `Client::stats()` reports
items sent, refused, dropped and unsent. `Client::close` gives what is queued one attempt; dropping the last client
handle stops without sending. Leave `Config::recorder` unset in production: it writes raw events.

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

`make lint test` runs clippy for both runtimes, the contract vectors (connection keys, signatures, the HTTP mapping)
and an end-to-end test against a local edge API that checks registration, signatures, sealed evidence, retries and
re-registration.

`make core EMBER_DIR=/path/to/ember-v1` refreshes the embedded inputs together from one Ember checkout: the
edge-core WebAssembly module (needs the Rust `wasm32-wasip1` target), the generated protobuf types and the vectors.
Rebuild and test before tagging a release.
