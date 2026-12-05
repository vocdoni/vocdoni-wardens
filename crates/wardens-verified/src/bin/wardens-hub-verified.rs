//! `wardens-hub-verified`: the wardens hub with the verified-election proof systems injected.
#![forbid(unsafe_code)]
use clap::Parser;
use node::hub::{HubArgs, start};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    node::init_tracing();
    let hub = start(&HubArgs::parse()).await?;
    node::stop_signal().await;
    tracing::info!("shutting down");
    hub.shutdown().await;
    Ok(())
}
