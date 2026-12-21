//! Sends one synthetic request through the Ember layer and waits until the platform accepts it:
//! `EMBER_SERVICE=shop EMBER_KEY_FILE=/etc/ember/shop.key cargo run --example smoke`. Use a disposable service.

use std::time::{Duration, Instant};

use tower::ServiceExt as _;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let config = ember::Config::from_env()?;
    let client = ember::Client::new(config)?;
    let app = axum::Router::new()
        .route("/smoke/{id}", axum::routing::get(|| async { "ok" }))
        .layer(client.layer());
    let req = axum::http::Request::get("/smoke/1?from=ember.rs").header("host", "smoke.test").body(axum::body::Body::empty())?;
    let resp = app.oneshot(req).await?;
    axum::body::to_bytes(axum::body::Body::new(resp.into_body()), usize::MAX).await?;

    let deadline = Instant::now() + Duration::from_secs(30);
    while client.stats().sent == 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let stats = client.stats();
    client.close(Duration::from_secs(5)).await?;
    println!("instance {:?}: {stats:?}", client.instance_id());
    if stats.sent == 0 {
        return Err("the platform did not accept the request within 30 s; see the ember logs".into());
    }
    Ok(())
}
