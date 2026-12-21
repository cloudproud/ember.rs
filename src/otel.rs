//! An OpenTelemetry span exporter that queues the service's spans for the platform. The background thread redacts
//! each span and seals the original with its resource and scope before sending it (docs/contract.md, "Capture").

use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::SpanData;
use prost::Message;

use crate::Client;

/// A [`opentelemetry_sdk::trace::SpanExporter`] that queues spans as trace exports, never waiting on the platform:
///
/// ```no_run
/// # let ember = ember::Client::from_env().unwrap();
/// let provider = opentelemetry_sdk::trace::SdkTracerProvider::builder()
///     .with_batch_exporter(ember.span_exporter())
///     .build();
/// ```
///
/// Exports over 1 MiB encoded or 4096 spans are dropped and counted. Put the server span around the Ember
/// middleware (the `opentelemetry` feature reads the active span), so the request's event carries that span's ids,
/// which join it to the span on the platform.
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
}

impl opentelemetry_sdk::trace::SpanExporter for SpanExporter {
    async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
        if batch.is_empty() {
            return Ok(());
        }
        let spans = batch.len();
        let resource_spans = group_spans_by_resource_and_scope(batch, &self.resource);
        let otlp = ExportTraceServiceRequest { resource_spans }.encode_to_vec();
        self.client.capture_traces(otlp, spans);
        Ok(())
    }

    fn set_resource(&mut self, resource: &Resource) {
        self.resource = resource.into();
    }
}

#[cfg(test)]
mod tests {
    use opentelemetry::trace::{Tracer as _, TracerProvider as _};
    use opentelemetry_sdk::trace::SdkTracerProvider;

    use crate::{Client, Config};

    #[test]
    fn exports_spans() {
        let client = Client::new(Config::new("shop")).unwrap();
        let provider = SdkTracerProvider::builder().with_simple_exporter(client.span_exporter()).build();
        provider.tracer("test").in_span("work", |_| {});
        provider.shutdown().unwrap();
        assert_eq!(client.stats().traces, 1);
    }
}
