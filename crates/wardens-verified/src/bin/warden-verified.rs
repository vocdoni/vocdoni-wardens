//! `warden-verified keygen|run|policy [sign]`: the warden node with the verified-election
//! proof systems injected.
#![forbid(unsafe_code)]
use anyhow::Context;
use clap::Parser;
use node::warden::{Cli, Cmd, PolicyArgs, PolicyCmd, describe_policy, sign_policy_file, start};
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
        Cmd::Policy(PolicyArgs {
            cmd:
                Some(PolicyCmd::Sign {
                    key,
                    input,
                    out_dir,
                }),
            ..
        }) => println!("{}", sign_policy_file(&key, &input, &out_dir)?.display()),
        Cmd::Policy(PolicyArgs {
            file: Some(file), ..
        }) => print!("{}", describe_policy(&file)?),
        Cmd::Policy(_) => anyhow::bail!("policy: give --file F, or the sign subcommand"),
    }
    Ok(())
}
