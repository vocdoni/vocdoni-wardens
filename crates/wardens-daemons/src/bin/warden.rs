//! `warden keygen|run|policy|vacuum|check-upgrade|downgrade-schema`: the warden node with the
//! ballot STARK validator and the complaint prover and verifier.
#![forbid(unsafe_code)]
use anyhow::Context;
use clap::Parser;
use wardens_daemons::policy::describe_stored;
use wardens_daemons::warden::{Cli, Cmd, start};
use wardens_node::identity;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    wardens_daemons::init_tracing();
    match Cli::parse().cmd {
        Cmd::Keygen { data_dir } => {
            let sk = identity::load_or_create(&data_dir).context("identity key")?;
            println!("{}", hex::encode(sk.public_key().as_bytes()));
        }
        Cmd::Run(args) => {
            let warden = start(&args).await?;
            wardens_daemons::stop_signal().await;
            tracing::info!("shutting down");
            warden.shutdown().await;
        }
        Cmd::Policy { data_dir, election } => print!("{}", describe_stored(&data_dir, &election)?),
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
