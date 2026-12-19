//! `wardens-cli verify election|receipt|group` and `watch group`: the SDK's checks, natively.
//! The JSON report goes to stdout; the exit code is 0 on `verified` (for a receipt, also
//! counted; for a group, `complete`), 1 on `refuted` (a group: `incomplete`), 3 on `verified`
//! with the receipt proven not counted, 2 on anything else. Ballot proofs are checked unless
//! `--no-proofs`, and a report without them says so in `warnings`.
#![forbid(unsafe_code)]
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Deserialize;
use wardens_sdk_wasm::group::{GroupReport, verify_group, watch_group};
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
    /// Verify an election, a receipt or a group against a trusted warden list.
    #[command(subcommand)]
    Verify(Verify),
    /// Watch a group until its end and report any shard seen closing early.
    #[command(subcommand)]
    Watch(Watch),
}

/// Names a group and pins its manifest (SPEC.md "Election groups").
#[derive(clap::Args)]
struct GroupArgs {
    /// Base URL of a hub of the group: it serves the manifest.
    #[arg(long)]
    hub: String,
    /// Group id, 32-byte hex.
    #[arg(long)]
    group: String,
    /// The manifest digest the organizer published, 32-byte hex.
    #[arg(long)]
    manifest_digest: String,
    /// Accept `http` hub URLs on loopback hosts (development only).
    #[arg(long)]
    dev: bool,
}

#[derive(Subcommand)]
enum Watch {
    /// Poll every shard until `end − 60 s`; print what was seen as JSON for `verify group
    /// --observations`.
    Group {
        #[command(flatten)]
        group: GroupArgs,
        /// Seconds between polls.
        #[arg(long, default_value_t = 30)]
        interval: u64,
    },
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
        /// Skip the ballot proofs (about a second each); the report warns they were not checked.
        #[arg(long)]
        no_proofs: bool,
    },
    /// Check one ballot receipt of an election, from its file or its verification code.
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
    /// Check every shard of a group and sum the covered tallies.
    Group {
        #[command(flatten)]
        group: GroupArgs,
        /// Trusted warden list file (README format).
        #[arg(long)]
        trusted: PathBuf,
        /// Skip the ballot proofs of every shard; the report warns they were not checked.
        #[arg(long)]
        no_proofs: bool,
        /// Shards checked at once.
        #[arg(long, default_value_t = 4)]
        parallel: usize,
        /// A `watch group` report: shards it saw closing early are `closed_early`.
        #[arg(long)]
        observations: Option<PathBuf>,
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
    match cli.command {
        Command::Verify(Verify::Group {
            group,
            trusted,
            no_proofs,
            parallel,
            observations,
        }) => {
            let r = rt.block_on(group_report(
                group,
                &trusted,
                !no_proofs,
                parallel,
                observations,
            ));
            println!("{}", r.to_json());
            group_exit_code(&r)
        }
        Command::Watch(Watch::Group { group, interval }) => {
            let seen = rt.block_on(watch_group(
                &group.hub,
                &group.group,
                &group.manifest_digest,
                std::time::Duration::from_secs(interval.max(1)),
                group.dev,
                |o| {
                    eprintln!(
                        "shard {} {}: {} at {}",
                        o.index,
                        hex(&o.election_id),
                        o.what,
                        o.at
                    )
                },
            ));
            match seen {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        Command::Verify(v) => {
            let report = rt.block_on(run(v));
            println!("{}", report.to_json());
            exit_code(&report)
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn group_report(
    g: GroupArgs,
    trusted: &Path,
    proofs: bool,
    parallel: usize,
    observations: Option<PathBuf>,
) -> GroupReport {
    let inputs = read(trusted).and_then(|t| Ok((t, observations.map(|p| read(&p)).transpose()?)));
    match inputs {
        Ok((list, seen)) => {
            verify_group(
                &g.hub,
                &g.group,
                &g.manifest_digest,
                &list,
                proofs,
                parallel,
                seen.as_deref(),
                g.dev,
                None,
            )
            .await
        }
        Err(e) => GroupReport {
            verdict: "error",
            error: Some(e),
            trusted_list_sha256: None,
            warnings: Vec::new(),
            outcome: None,
        },
    }
}

/// 0 complete, 1 incomplete, 2 an error.
fn group_exit_code(r: &GroupReport) -> ExitCode {
    match r.verdict {
        "complete" => ExitCode::SUCCESS,
        "incomplete" => ExitCode::from(1),
        _ => ExitCode::from(2),
    }
}

async fn run(v: Verify) -> Report {
    match v {
        Verify::Election {
            hub,
            trusted,
            election,
            no_proofs,
        } => match read(&trusted) {
            Ok(list) => {
                verify_election(
                    &hub,
                    &election,
                    &list,
                    TRUST_SOURCE,
                    !no_proofs,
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
        Verify::Group { group, .. } => input_error(
            &group.hub,
            "",
            "",
            CheckKind::Full,
            "a group check prints a group report".into(),
        ),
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

/// A verified check with an uncounted receipt is not a success: `&&` must not read it as one.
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
