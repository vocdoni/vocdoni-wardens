//! `warden-verified keygen|run|policy|vacuum`: the warden node with the verified-election proof systems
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
        Cmd::Vacuum { data_dir } => {
            let v = wardens_node::vacuum(&data_dir).context("vacuum")?;
            println!("warden.db: {} -> {} bytes", v.before, v.after);
        }
        Cmd::DowngradeSchema { data_dir, version } => {
            let v = wardens_node::downgrade_schema(&data_dir, version).context("downgrade")?;
            println!("warden.db is at schema {v}");
        }
        Cmd::CheckUpgrade { data_dir } => {
            println!("warden.db: {}", wardens_node::check_upgrade(&data_dir)?);
        }
    }
    Ok(())
}
