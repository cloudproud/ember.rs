//! `ember-envoy`: captures the requests that pass through Envoy; see README.md.

mod processor;
mod spans;
#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::time::Duration;

use envoy_types::pb::envoy::service::ext_proc::v3::external_processor_server::ExternalProcessorServer;
use opentelemetry_proto::tonic::collector::trace::v1::trace_service_server::TraceServiceServer;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::oneshot;

/// How long open streams may take after a stop signal, and Ember's last batches after them. Together they fit in
/// Kubernetes' default 30 s.
const DRAIN: Duration = Duration::from_secs(20);
const FLUSH: Duration = Duration::from_secs(5);

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = tracing_subscriber::EnvFilter::builder().with_default_directive(tracing::Level::INFO.into());
    tracing_subscriber::fmt().with_env_filter(filter.from_env_lossy()).init();

    let listen: SocketAddr = var("EMBER_ENVOY_LISTEN").as_deref().unwrap_or("0.0.0.0:50051").trim().parse()
        .map_err(|e| format!("EMBER_ENVOY_LISTEN: {e}"))?;
    let routes = processor::Routes::parse(&var("EMBER_ENVOY_ROUTES").unwrap_or_default())
        .map_err(|e| format!("EMBER_ENVOY_ROUTES: {e}"))?;
    if var("EMBER_KEY").is_none() && var("EMBER_KEY_FILE").is_none() {
        return Err("set EMBER_KEY or EMBER_KEY_FILE".into());
    }
    let ember = ember::Client::from_env()?;
    let spans = spans::Spans::new(ember.clone());
    let processor = processor::Processor { ember: ember.clone(), routes, spans: spans.clone() };
    let server = tonic::transport::Server::builder()
        .add_service(ExternalProcessorServer::new(processor))
        .add_service(TraceServiceServer::new(spans.clone()));

    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let (stopping, stopped) = oneshot::channel();
    let shutdown = async move {
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
        let _ = stopping.send(());
    };
    let drained = async {
        match stopped.await {
            Ok(()) => tokio::time::sleep(DRAIN).await,
            Err(_) => std::future::pending().await,
        }
    };
    tracing::info!(%listen, "waiting for Envoy");
    tokio::select! {
        result = server.serve_with_shutdown(listen, shutdown) => result?,
        _ = drained => tracing::warn!("streams still open after {DRAIN:?}"),
    }
    spans.release();
    if let Err(e) = ember.close(FLUSH).await {
        tracing::warn!(error = %e, "unsent capture");
    }
    tracing::info!(stats = ?ember.stats(), "stopped");
    Ok(())
}
