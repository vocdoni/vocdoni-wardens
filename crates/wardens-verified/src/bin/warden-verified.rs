//! `warden-verified keygen|run|policy`: the warden node with the verified-election proof systems
//! injected.
#![forbid(unsafe_code)]
use anyhow::Context;
use clap::Parser;
use wardens_node::identity;
use wardens_verified::warden::{Cli, Cmd, describe_policy, start};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    wardens_verified::init_tracing();
    match Cli::parse().cmd {
        Cmd::Keygen { data_dir } => {
            let sk = identity::load_or_create(&data_dir).context("identity key")?;
            println!("{}", hex::encode(sk.public_key().as_bytes()));
        }
        Cmd::Run(args) => {
            let warden = start(&args).await?;
            wardens_verified::stop_signal().await;
            tracing::info!("shutting down");
            warden.shutdown().await;
        }
        Cmd::Policy { file } => print!("{}", describe_policy(&file)?),
    }
    Ok(())
}
