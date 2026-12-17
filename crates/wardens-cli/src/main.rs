//! `wardens-cli verify election|receipt`: the SDK's checks, natively. The Report JSON goes to
//! stdout; the exit code is 0 on `verified` (for a receipt, also counted), 1 on `refuted`, 3 on
//! `verified` with the receipt proven not counted, 2 on anything else.
#![forbid(unsafe_code)]
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Deserialize;
use wardens_sdk_wasm::{
    CheckKind, Report, Verdict, check_receipt, check_receipt_code, verify_election,
};

/// The trust anchor is always the caller's file.
const TRUST_SOURCE: &str = "user";

#[derive(Parser)]
#[command(name = "wardens-cli", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify an election or a receipt against a trusted warden list.
    #[command(subcommand)]
    Verify(Verify),
}

#[derive(Subcommand)]
enum Verify {
    /// Check a whole election.
    Election {
        /// Hub base URL.
        #[arg(long)]
        hub: String,
        /// Trusted warden list file (README format).
        #[arg(long)]
        trusted: PathBuf,
        /// Election id, 32-byte hex.
        #[arg(long)]
        election: String,
        /// Also check every ballot proof (verified elections).
        #[arg(long)]
        proofs: bool,
    },
    /// Check one ballot receipt of a verified election, from its file or its verification code.
    Receipt {
        /// Hub base URL.
        #[arg(long)]
        hub: String,
        /// Trusted warden list file (README format).
        #[arg(long)]
        trusted: PathBuf,
        /// Receipt JSON file: electionId, pkgDigest, paramsHex.
        #[arg(long, required_unless_present = "code", conflicts_with = "code")]
        receipt: Option<PathBuf>,
        /// The 130-character verification code the voting app shows.
        #[arg(long)]
        code: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReceiptFile {
    election_id: String,
    pkg_digest: String,
    params_hex: String,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return fail(format!("runtime: {e}")),
    };
    let report = rt.block_on(run(cli.command));
    println!("{}", report.to_json());
    exit_code(&report)
}

async fn run(command: Command) -> Report {
    let Command::Verify(v) = command;
    match v {
        Verify::Election {
            hub,
            trusted,
            election,
            proofs,
        } => match read(&trusted) {
            Ok(list) => {
                verify_election(
                    &hub,
                    &election,
                    &list,
                    TRUST_SOURCE,
                    proofs,
                    None,
                    None,
                    None,
                )
                .await
            }
            Err(e) => input_error(&hub, &election, "", CheckKind::Full, e),
        },
        Verify::Receipt {
            hub,
            trusted,
            code: Some(code),
            ..
        } => match read(&trusted) {
            Ok(list) => check_receipt_code(&hub, &code, &list, TRUST_SOURCE).await,
            Err(e) => input_error(&hub, "", "", CheckKind::Light, e),
        },
        Verify::Receipt {
            hub,
            trusted,
            receipt,
            code: None,
        } => {
            let loaded = read(&trusted).and_then(|l| {
                let path = receipt.ok_or("--receipt or --code is required")?;
                Ok((l, read_receipt(&path)?))
            });
            match loaded {
                Ok((list, f)) => {
                    check_receipt(
                        &hub,
                        &f.election_id,
                        &f.pkg_digest,
                        &list,
                        TRUST_SOURCE,
                        &f.params_hex,
                    )
                    .await
                }
                Err(e) => input_error(&hub, "", "", CheckKind::Light, e),
            }
        }
    }
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_receipt(path: &Path) -> Result<ReceiptFile, String> {
    let text = read(path)?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// An `incomplete` report for a file that could not be read: no request was made.
fn input_error(hub: &str, election: &str, list: &str, kind: CheckKind, e: String) -> Report {
    let mut r = Report::new(Some(hub), election, list, TRUST_SOURCE, kind);
    r.error = Some(e);
    r
}

/// A verified election with an uncounted receipt is not a success: `&&` must not read it as one.
fn exit_code(r: &Report) -> ExitCode {
    match r.verdict {
        Verdict::Verified if r.receipt.as_ref().is_some_and(|x| !x.counted) => ExitCode::from(3),
        Verdict::Verified => ExitCode::SUCCESS,
        Verdict::Refuted => ExitCode::from(1),
        _ => ExitCode::from(2),
    }
}

fn fail(msg: String) -> ExitCode {
    eprintln!("{msg}");
    ExitCode::from(2)
}
