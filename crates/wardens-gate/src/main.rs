//! `wardens-gate`: the invitation mailer and challenge-gated CSP of the voting app.
#![forbid(unsafe_code)]
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::anyhow;
use clap::Parser;
use tracing_subscriber::EnvFilter;
use wardens_gate::{GateConfig, Limits, MailConfig, mail::RESEND_URL};
use zeroize::Zeroizing;

#[derive(Parser, Debug)]
#[command(
    name = "wardens-gate",
    version,
    about = "Invitation mail and a challenge-gated CSP for one wardens hub"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:8095")]
    listen: SocketAddr,
    /// The one hub this gate serves.
    #[arg(long)]
    hub: String,
    /// The hub's URL as browsers reach it, which `/config` reports; default: `--hub`.
    #[arg(long)]
    public_hub: Option<String>,
    /// The voting app's base URL: links are `<vote-url>/vote/<electionId>#<seed>`.
    #[arg(long)]
    vote_url: String,
    /// The voting app's origin (repeatable); no `*`.
    #[arg(long = "cors-origin", value_name = "ORIGIN")]
    cors_origins: Vec<String>,
    /// Keys and state: `csp.seed` (back it up: losing it ends every running open election),
    /// `hmac.key` and `gate.db`.
    #[arg(long)]
    data_dir: PathBuf,
    /// Write each mail, voting link included, as a file here instead of sending it. Tests only:
    /// refused without `--dev`.
    #[arg(long)]
    mail_outbox: Option<PathBuf>,
    /// Development and test networks: allows `--mail-outbox`.
    #[arg(long)]
    dev: bool,
    /// Take the client address from the last value of this header. The gate must then be
    /// reachable only through the proxy that sets it.
    #[arg(long)]
    client_ip_header: Option<String>,
    #[arg(long, default_value_t = 64 * 1024)]
    max_body_bytes: usize,
    /// Requests per client in a burst, and refilled per minute.
    #[arg(long, default_value_t = 30)]
    burst: u32,
    #[arg(long, default_value_t = 60)]
    per_minute: u32,
    #[arg(long, default_value_t = 60)]
    credentials_per_ip_hour: u64,
    #[arg(long, default_value_t = 50)]
    invitations_per_election: u64,
    #[arg(long, default_value_t = 2)]
    mails_per_address: u64,
    #[arg(long, default_value_t = 100)]
    mails_per_day: u64,
    #[arg(long, default_value_t = 1000)]
    mails_per_month: u64,
    /// The challenge's largest number: about a second of SHA-256 on a phone at 50,000.
    #[arg(long, default_value_t = 50_000, value_parser = clap::value_parser!(u64).range(1_000..=10_000_000))]
    challenge_max_number: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    let a = Args::parse();
    let key = std::env::var("RESEND_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    let from = std::env::var("MAIL_FROM").ok().filter(|f| !f.is_empty());
    let mail = match (key, from, a.mail_outbox) {
        (Some(_), _, Some(_)) => {
            return Err(anyhow!(
                "RESEND_API_KEY and --mail-outbox exclude each other"
            ));
        }
        (Some(key), Some(from), None) => MailConfig::Resend {
            key: Zeroizing::new(key),
            from,
            url: RESEND_URL.into(),
        },
        (Some(_), None, None) => return Err(anyhow!("RESEND_API_KEY needs MAIL_FROM")),
        (None, _, Some(_)) if !a.dev => {
            return Err(anyhow!(
                "--mail-outbox writes voting links to disk: it needs --dev"
            ));
        }
        (None, _, Some(dir)) => MailConfig::Outbox(dir),
        (None, _, None) => MailConfig::None,
    };
    let mut config = GateConfig::new(&a.hub, &a.vote_url, a.data_dir);
    config.listen = a.listen;
    config.public_hub = a.public_hub;
    config.cors_origins = a.cors_origins;
    config.mail = mail;
    config.client_ip_header = a.client_ip_header;
    if let Ok(contact) = std::env::var("MAIL_ABUSE_CONTACT") {
        config.abuse_contact = contact;
    }
    config.limits = Limits {
        max_body_bytes: a.max_body_bytes,
        burst: a.burst,
        per_minute: a.per_minute,
        credentials_per_ip_hour: a.credentials_per_ip_hour,
        invitations_per_election: a.invitations_per_election,
        mails_per_address: a.mails_per_address,
        mails_per_day: a.mails_per_day,
        mails_per_month: a.mails_per_month,
        challenge_max_number: a.challenge_max_number,
    };
    let gate = wardens_gate::run(config).await?;
    tracing::info!(csp_public_key = %hex::encode(gate.csp_public_key.as_bytes()), "gate ready");
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate())?;
        tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    gate.shutdown().await;
    Ok(())
}
