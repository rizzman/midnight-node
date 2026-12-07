use std::net::SocketAddr;

use key_delivery_provider::serve;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let bind = std::env::var("PROVIDER_BIND").unwrap_or_else(|_| "127.0.0.1:8788".into());
    let addr: SocketAddr = bind.parse()?;
    let relay = std::env::var("RELAY_BASE").unwrap_or_else(|_| "http://127.0.0.1:8787".into());
    serve(addr, relay).await
}
