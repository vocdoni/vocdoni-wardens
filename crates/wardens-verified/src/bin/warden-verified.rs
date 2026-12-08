//! `warden-verified keygen|run|policy`: the warden node with the verified-election proof systems
//! injected.
#![forbid(unsafe_code)]
use anyhow::Context;
use clap::Parser;
use node::warden::{Cli, Cmd, describe_policy, start};
use wardens_node::identity;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    node::init_tracing();
    match Cli::parse().cmd {
        Cmd::Keygen { data_dir } => {
            let sk = identity::load_or_create(&data_dir).context("identity key")?;
            println!("{}", hex::encode(sk.public_key().as_bytes()));
        }
        Cmd::Run(args) => {
            let warden = start(&args).await?;
            node::stop_signal().await;
            tracing::info!("shutting down");
            warden.shutdown().await;
        }
        Cmd::Policy { file } => print!("{}", describe_policy(&file)?),
    }
    Ok(())
}
