//! `wardens-hub-verified`: the wardens hub with the verified-election proof systems injected.
#![forbid(unsafe_code)]
use clap::Parser;
use wardens_verified::hub::{HubArgs, start};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    wardens_verified::init_tracing();
    let hub = start(&HubArgs::parse()).await?;
    wardens_verified::stop_signal().await;
    tracing::info!("shutting down");
    hub.shutdown().await;
    Ok(())
}
