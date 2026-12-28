//! An OpenTelemetry span exporter that queues the service's spans for the platform. The background thread redacts
//! each span and seals the original with its resource and scope before sending it (docs/contract.md, "Capture").

use opentelemetry::KeyValue;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans};
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::SpanData;
use prost::Message;

use crate::Client;
use crate::worker::{BATCH_RECORDS, MAX_ITEM_BYTES};

mod sql;
pub(super) use sql::Sql;

/// An encoded trace export, at most: an item less its envelope.
const MAX_EXPORT_BYTES: usize = MAX_ITEM_BYTES - 64;

/// A [`opentelemetry_sdk::trace::SpanExporter`] that queues spans as trace exports, never waiting on the platform:
///
/// ```no_run
/// # let ember = ember::Client::from_env().unwrap();
/// let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
///     .with_batch_exporter(ember.span_exporter())
///     .build();
/// ```
///
/// Exports over 1 MiB encoded or 4096 spans are split; a single span over 1 MiB is dropped and counted. An attribute
/// set more than once keeps its last value. Put the server span around the Ember middleware (the `opentelemetry`
/// feature reads the active span), so the request's event carries that span's ids, which join it to the span on the
/// platform, and the span carries the matched route as `http.route`.
#[derive(Debug)]
pub struct SpanExporter {
    client: Client,
    resource: ResourceAttributesWithSchema,
}

impl Client {
    /// An OpenTelemetry span exporter that sends the service's spans through this client.
    pub fn span_exporter(&self) -> SpanExporter {
        SpanExporter { client: self.clone(), resource: ResourceAttributesWithSchema::default() }
    }

    /// Queues spans that arrived as OTLP, such as a gateway's. A span needs its `http.route` or `ember.job` already.
    pub fn export_spans(&self, spans: ResourceSpans) {
        split(self.inner.sql.prepare(spans), MAX_EXPORT_BYTES, &mut |otlp, count| self.capture_traces(otlp, count));
    }
}

impl opentelemetry_sdk::trace::SpanExporter for SpanExporter {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if !batch.is_empty() {
            encode(batch, &self.resource, &self.client.inner.sql, MAX_EXPORT_BYTES, &mut |otlp, spans| {
                self.client.capture_traces(otlp, spans)
            });
        }
        Ok(())
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.resource = resource.into();
    }
}

/// Passes `batch` to `send` as encoded exports with their span counts.
fn encode(
    mut batch: Vec<SpanData>,
    resource: &ResourceAttributesWithSchema,
    sql: &Sql,
    max_bytes: usize,
    send: &mut impl FnMut(Vec<u8>, usize),
) {
    for span in &mut batch {
        keep_last(&mut span.attributes);
    }
    for spans in group_spans_by_resource_and_scope(batch, resource) {
        split(sql.prepare(spans), max_bytes, send);
    }
}

/// Keeps the last value of each attribute, as OpenTelemetry defines setting one again. The Rust SDK appends instead,
/// and the platform ignores a repeated key.
fn keep_last(attributes: &mut Vec<KeyValue>) {
    let mut i = 0;
    while i < attributes.len() {
        if attributes[i + 1..].iter().any(|a| a.key == attributes[i].key) {
            attributes.remove(i);
        } else {
            i += 1;
        }
    }
}

/// Encodes `spans` for `send`, halving what is over a limit.
fn split(mut spans: ResourceSpans, max_bytes: usize, send: &mut impl FnMut(Vec<u8>, usize)) {
    let count = spans.scope_spans.iter().map(|s| s.spans.len()).sum();
    if count > 1 && (count > BATCH_RECORDS || spans.encoded_len() > max_bytes) {
        let scopes = spans.scope_spans.len();
        let rest = if scopes > 1 {
            spans.scope_spans.split_off(scopes / 2)
        } else {
            let scope = &mut spans.scope_spans[0];
            let rest = scope.spans.split_off(count / 2);
            vec![ScopeSpans { scope: scope.scope.clone(), spans: rest, schema_url: scope.schema_url.clone() }]
        };
        let rest =
            ResourceSpans { resource: spans.resource.clone(), scope_spans: rest, schema_url: spans.schema_url.clone() };
        split(spans, max_bytes, send);
        split(rest, max_bytes, send);
        return;
    }
    send(ExportTraceServiceRequest { resource_spans: vec![spans] }.encode_to_vec(), count);
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use opentelemetry::trace::{Span as _, SpanKind, Tracer as _, TracerProvider as _};
    use opentelemetry_sdk::trace::{SdkTracer, SdkTracerProvider, SpanExporter};

    use super::*;
    use crate::producer::tests::registration;
    use crate::{Config, pb, producer};

    /// Keeps what a tracer exports.
    #[derive(Clone, Debug, Default)]
    pub(crate) struct Spans(Arc<Mutex<Vec<SpanData>>>);

    impl SpanExporter for Spans {
        async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
            self.0.lock().unwrap().extend(batch);
            Ok(())
        }
    }

    impl Spans {
        /// A tracer that exports to `self` when a span ends.
        pub(crate) fn tracer(&self) -> SdkTracer {
            SdkTracerProvider::builder().with_simple_exporter(self.clone()).build().tracer("test")
        }

        pub(crate) fn take(&self) -> Vec<SpanData> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    /// A SERVER span as tracing around the middleware starts it, without a route.
    pub(crate) fn server_span(tracer: &SdkTracer) -> opentelemetry::Context {
        use opentelemetry::trace::TraceContextExt as _;
        let span = tracer.span_builder("request").with_kind(SpanKind::Server).start(tracer);
        opentelemetry::Context::new().with_span(span)
    }

    /// The values of a span's `http.route` attributes.
    pub(crate) fn routes(span: &SpanData) -> Vec<String> {
        span.attributes.iter().filter(|a| a.key.as_str() == "http.route").map(|a| a.value.to_string()).collect()
    }

    #[test]
    fn exports_spans() {
        let client = Client::new(Config::new("shop")).unwrap();
        let provider = SdkTracerProvider::builder().with_simple_exporter(client.span_exporter()).build();
        provider.tracer("test").in_span("work", |_| {});
        provider.shutdown().unwrap();
        assert_eq!(client.stats().traces, 1);
    }

    #[test]
    fn last_attribute_value_wins() {
        let spans = Spans::default();
        let mut span = spans.tracer().start("request");
        span.set_attribute(KeyValue::new("http.route", "/files/{*rest}"));
        span.set_attribute(KeyValue::new("http.request.method", "GET"));
        span.set_attribute(KeyValue::new("http.route", "/files/{rest...}"));
        span.end();
        let mut exported = Vec::new();
        encode(spans.take(), &Default::default(), &Sql::default(), MAX_EXPORT_BYTES, &mut |otlp, _| exported.push(otlp));
        let export = ExportTraceServiceRequest::decode(exported[0].as_slice()).unwrap();
        let attributes = &export.resource_spans[0].scope_spans[0].spans[0].attributes;
        let keys: Vec<&str> = attributes.iter().map(|a| a.key.as_str()).collect();
        assert_eq!(keys, ["http.request.method", "http.route"]);
        assert_eq!(attributes[1].value, Some(opentelemetry::Value::from("/files/{rest...}").into()));
    }

    #[test]
    fn a_job_name_stays_readable_in_the_redacted_span() {
        let spans = Spans::default();
        let tracer = spans.tracer();
        let mut span = tracer.span_builder("process").with_kind(SpanKind::Consumer).start(&tracer);
        span.set_attribute(KeyValue::new("ember.job", "unnamed"));
        span.set_attribute(KeyValue::new("invoice.id", "invoice-4711"));
        span.set_attribute(KeyValue::new("ember.job", "invoices.send"));
        span.end();
        let mut items = Vec::new();
        encode(spans.take(), &Default::default(), &Sql::default(), MAX_EXPORT_BYTES, &mut |otlp, _| {
            let export = pb::TraceExport { otlp, request: String::new(), process: None };
            items.push(pb::Capture { item: Some(pb::capture::Item::Traces(export)) });
        });
        let registration = registration("018e8a56-45dd-78e1-b18b-c3d41584c76c").encode_to_vec();
        let mut producer = producer::new(producer::Runtime::Auto.resolve().unwrap(), &registration, None).unwrap();
        let mut out = Vec::new();
        producer.seal(&pb::CaptureBatch { items }.encode_to_vec(), &mut out).unwrap();
        let sealed = pb::SealedBatch::decode(out.as_slice()).unwrap();
        assert_eq!(sealed.spans.len(), 1);
        let attributes = &sealed.spans[0].span.as_ref().unwrap().attributes;
        assert_eq!(attributes.len(), 2);
        let find = |key: &str| attributes.iter().find(|a| a.key == key).unwrap();
        let job = find("ember.job");
        assert_eq!((job.value.as_deref(), job.hash.as_str()), (Some("invoices.send"), ""));
        let id = find("invoice.id");
        assert_eq!((id.value.as_deref(), id.hash.len()), (None, 32));
        assert!(!out.windows(12).any(|w| w == b"invoice-4711"));
    }

    #[test]
    fn large_exports_are_split_without_losing_spans() {
        let spans = Spans::default();
        let provider = SdkTracerProvider::builder().with_simple_exporter(spans.clone()).build();
        for scope in ["a", "b", "c"] {
            for i in 0..5 {
                let mut span = provider.tracer(scope).start(format!("{scope}{i}"));
                span.set_attribute(KeyValue::new("db.query.text", "x".repeat(1000)));
            }
        }
        let resource = (&Resource::builder().with_service_name("shop").build()).into();
        let mut names = Vec::new();
        encode(spans.take(), &resource, &Sql::default(), 2600, &mut |otlp, count| {
            assert!(otlp.len() <= 2700, "{}", otlp.len());
            let export = ExportTraceServiceRequest::decode(otlp.as_slice()).unwrap();
            let group = &export.resource_spans[0];
            assert!(!group.resource.as_ref().unwrap().attributes.is_empty());
            let before = names.len();
            for scope in &group.scope_spans {
                let name = &scope.scope.as_ref().unwrap().name;
                assert!(scope.spans.iter().all(|s| s.name.starts_with(name)));
                names.extend(scope.spans.iter().map(|s| s.name.clone()));
            }
            assert_eq!(names.len() - before, count);
        });
        names.sort();
        let want: Vec<String> = ["a", "b", "c"].iter().flat_map(|s| (0..5).map(move |i| format!("{s}{i}"))).collect();
        assert_eq!(names, want);
    }
}
