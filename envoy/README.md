# ember-envoy

Captures a service's requests from the Envoy in front of it, for services you cannot add an SDK or sensor to: a
vendor's image, a low-code platform, a language without an SDK. Envoy sends it a copy of each request and response
through [external processing](https://www.envoyproxy.io/docs/envoy/latest/configuration/http/http_filters/ext_proc_filter)
in shadow mode: it does not wait for an answer and keeps serving when ember-envoy is slow, stopped or unreachable.
The Rust SDK in this repository then seals the capture inside your network.

Prefer an SDK where you can use one: it also sees principals, spans and database calls.

- **Envoy Gateway**: [examples/envoy-gateway.yaml](examples/envoy-gateway.yaml) attaches it to one HTTPRoute.
- **No gateway yet**: [examples/envoy.yaml](examples/envoy.yaml) is a standalone Envoy in front of the service. That
  Envoy is then on the path of every request, so run replicas of it.

Run one ember-envoy per Ember service. The image, `ghcr.io/cloudproud/ember-envoy:v0.4.0`, is Linux x86-64.

## Configure

| Variable | Default | Meaning |
|---|---|---|
| `EMBER_ENVOY_ROUTES` | | Comma-separated path templates to capture; see below. |
| `EMBER_ENVOY_LISTEN` | `0.0.0.0:50051` | Where to accept Envoy's plaintext gRPC. |
| `RUST_LOG` | `info` | The log filter. |

`EMBER_SERVICE`, `EMBER_KEY` or `EMBER_KEY_FILE`, `EMBER_API_URL` and `EMBER_TRUSTED_PROXIES` are those of the
[SDK](../README.md#capture-requests); the service and a key are required. Set `EMBER_TRUSTED_PROXIES` to the networks
of the load balancers in front of Envoy, or their addresses count as the clients'.

Envoy sends requests as it received them, credentials included, over plaintext gRPC. Keep that hop inside your
network and let only Envoy reach the port.

## Routes

Ember learns a profile per method and route template. Envoy does not know the service's router, so name the routes:
`{name}` matches one path segment and `{*rest}` the remainder. A literal path wins over a wildcard.

- **With routes**, only requests that match one are captured.
- **Without routes**, every request is captured under its path. Use this only when paths hold few distinct values.

Give each thing you want learned separately its own literal route, such as one per webhook. One wildcard over all of
them learns them as a single operation. Templates are readable in Ember: put no secrets or client data in them.

## What Envoy must send

Both examples set these; keep them when you adapt your own configuration:

- shadow mode (`shadowMode`, or `observability_mode` in Envoy itself) and fail open. Without shadow mode every
  request waits for ember-envoy, which then lets it pass unchanged and logs a warning;
- request and response bodies as `Streamed`. Shadow mode sends no body in the buffered modes. The response body is
  only counted, never kept;
- the request attribute `source.address`, or events carry no client address.

## Join requests to traces

Envoy can start a span for each request, or continue the caller's trace, and pass it on to the service in
`traceparent`. Point its OpenTelemetry tracing at ember-envoy, on the same port, as both examples do. Each captured
request then carries the ids of Envoy's server span, and Ember learns that span under the request's route. Spans the
service itself sends to Ember under that `traceparent` belong to the same trace.

- Only spans of captured requests that matched one of `EMBER_ENVOY_ROUTES` are sent. All others are dropped, and so
  are those of Envoy's own calls, such as the one to ember-envoy.
- Envoy exports spans every 5 seconds. A captured request waits up to 10 seconds for its span inside ember-envoy, then
  is sent without it. Envoy and the service never wait.
- Run one replica. With more, a request and its span can reach different ones: the request is then sent without its
  span, and the span is dropped.
- Envoy exports no span for a request whose caller marked it as not sampled. Its `always_on` sampler (Envoy Gateway:
  `provider.openTelemetry.sampler.type: AlwaysOn`) exports one anyway.
- Tracing is a setting of the whole gateway: Envoy then sets `traceparent` on the requests of every route, and with
  `always_on` marks them all as sampled, even on routes whose spans it does not export. Services behind the same
  gateway that follow the caller's sampling then record more traces.

## What an event holds

[What gets sent](../README.md#what-gets-sent) lists what an event holds. Headers are as Envoy forwards them, so they
include those it adds. After a WebSocket upgrade nothing further is captured.
