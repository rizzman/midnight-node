use std::net::SocketAddr;

use key_delivery_relay::{serve, DEFAULT_MAX_COVER_RPS};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let bind = std::env::var("RELAY_BIND").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let addr: SocketAddr = bind.parse()?;
    let max_cover_rps = std::env::var("MAX_COVER_RPS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_MAX_COVER_RPS);
    serve(addr, max_cover_rps).await
}
