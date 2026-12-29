//! `wardens-hub`: the wardens hub with the ballot STARK validator and complaint verifier.
#![forbid(unsafe_code)]
use clap::Parser;
use wardens_daemons::hub::{HubArgs, offline, start};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    wardens_daemons::init_tracing();
    let args = HubArgs::parse();
    if let Some(done) = offline(&args) {
        return done;
    }
    let hub = start(&args).await?;
    wardens_daemons::stop_signal().await;
    tracing::info!("shutting down");
    hub.shutdown().await;
    Ok(())
}
