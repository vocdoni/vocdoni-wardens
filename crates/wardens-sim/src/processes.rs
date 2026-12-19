//! Multi-process mode: the hub and every warden are separate OS processes started from the
//! release binaries (`wardens-hub`, `warden`).
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::process::{Child, Command};

use crate::{Cluster, ClusterOpts, write_lists};

/// One managed process: how to start it again and its current child, if running.
struct Proc {
    name: String,
    bin: PathBuf,
    args: Vec<OsString>,
    work: PathBuf,
    child: Option<Child>,
}

impl Proc {
    /// Spawns the process; logs append, so a restart keeps the earlier output.
    fn spawn(&mut self) -> Result<()> {
        let log = |suffix: &str| -> Result<Stdio> {
            let f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(self.work.join(format!("{}{suffix}", self.name)))?;
            Ok(Stdio::from(f))
        };
        let child = Command::new(&self.bin)
            .args(&self.args)
            .env("NO_COLOR", "1")
            .stdout(log(".log")?)
            .stderr(log(".err.log")?)
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawning {}", self.name))?;
        self.child = Some(child);
        Ok(())
    }
}

/// Signal used to stop one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopSignal {
    /// SIGTERM: both binaries shut down gracefully.
    Term,
    /// SIGKILL: a crash.
    Kill,
}

pub struct Running {
    procs: Vec<Proc>,
}

async fn signal(pid: u32, sig: &str) {
    let _ = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .await;
}

impl Running {
    /// SIGTERM (graceful shutdown of both binaries), then wait; kill if it does not exit.
    pub async fn shutdown(mut self) {
        for p in self.procs.iter_mut().rev() {
            let Some(mut child) = p.child.take() else {
                continue;
            };
            if let Some(pid) = child.id() {
                signal(pid, "-TERM").await;
            }
            let wait = tokio::time::timeout(Duration::from_secs(20), child.wait());
            if wait.await.is_err() {
                tracing::warn!(name = %p.name, "did not exit after SIGTERM, killing");
                let _ = child.kill().await;
            }
        }
    }

    /// `(name, pid)` of every process that is currently running.
    pub fn pids(&self) -> Vec<(String, u32)> {
        self.procs
            .iter()
            .filter_map(|p| Some((p.name.clone(), p.child.as_ref()?.id()?)))
            .collect()
    }

    fn proc_mut(&mut self, name: &str) -> Result<&mut Proc> {
        self.procs
            .iter_mut()
            .find(|p| p.name == name)
            .with_context(|| format!("no process named {name}"))
    }

    /// Stops `name` with `sig` and waits for it to exit (SIGKILL after 20 s for SIGTERM).
    pub async fn stop(&mut self, name: &str, sig: StopSignal) -> Result<()> {
        let p = self.proc_mut(name)?;
        let Some(mut child) = p.child.take() else {
            bail!("{name} is not running");
        };
        if let Some(pid) = child.id() {
            signal(
                pid,
                match sig {
                    StopSignal::Term => "-TERM",
                    StopSignal::Kill => "-KILL",
                },
            )
            .await;
        }
        if tokio::time::timeout(Duration::from_secs(20), child.wait())
            .await
            .is_err()
        {
            tracing::warn!(%name, "did not exit after the signal, killing");
            let _ = child.kill().await;
        }
        Ok(())
    }

    /// Starts `name` again with the arguments of its first start.
    pub fn restart(&mut self, name: &str) -> Result<()> {
        let p = self.proc_mut(name)?;
        if p.child.is_some() {
            bail!("{name} is still running");
        }
        p.spawn()
    }
}

fn free_port() -> Result<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").context("finding a free port")?;
    Ok(l.local_addr()?.port())
}

pub async fn start(
    work: &Path,
    opts: &ClusterOpts,
    hub_bin: &Path,
    warden_bin: &Path,
) -> Result<Cluster> {
    for b in [hub_bin, warden_bin] {
        if !b.is_file() {
            bail!(
                "binary {} not found (cargo build --release -p wardens-hub -p wardens-node)",
                b.display()
            );
        }
    }
    let hub_dir = work.join("hub");
    let mut keys = Vec::new();
    let mut warden_dirs = Vec::new();
    for i in 1..=opts.nu {
        let dir = work.join(format!("warden-{i}"));
        let out = Command::new(warden_bin)
            .arg("keygen")
            .arg("--data-dir")
            .arg(&dir)
            .output()
            .await
            .context("running warden keygen")?;
        if !out.status.success() {
            bail!(
                "warden keygen failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let hex = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let bytes = hex::decode(&hex).context("hex from warden keygen")?;
        keys.push(wardens_crypto::WardenPublicKey::from_bytes(&bytes)?);
        warden_dirs.push(dir);
    }
    let trusted_file = write_lists(work, &keys)?;
    let registry: PathBuf = work.join("registry.txt");

    let port = free_port()?;
    let hub_url = format!("http://127.0.0.1:{port}");
    let mut hub_args: Vec<OsString> = vec![
        "--listen".into(),
        format!("127.0.0.1:{port}").into(),
        "--data-dir".into(),
        hub_dir.clone().into(),
        "--registry".into(),
        registry.into(),
        "--max-batch".into(),
        (opts.batch.max(wardens_protocol::wire::DEFAULT_MAX_BATCH))
            .to_string()
            .into(),
        "--ack-timeout-secs".into(),
        opts.ack_timeout_secs.to_string().into(),
        "--partial-grace-secs".into(),
        opts.partial_grace_secs.to_string().into(),
        // The simulator's organizers are throwaway keys.
        "--allow-any-organizer".into(),
    ];
    hub_args.extend(opts.hub_args.iter().map(OsString::from));
    let mut hub = Proc {
        name: "hub".into(),
        bin: hub_bin.to_path_buf(),
        args: hub_args,
        work: work.to_path_buf(),
        child: None,
    };
    hub.spawn()?;
    let mut procs = vec![hub];
    crate::wait_health(&hub_url).await?;
    for (i, dir) in warden_dirs.iter().enumerate() {
        let mut p = Proc {
            name: format!("warden-{}", i + 1),
            bin: warden_bin.to_path_buf(),
            args: vec![
                "run".into(),
                "--data-dir".into(),
                dir.clone().into(),
                "--hub".into(),
                hub_url.clone().into(),
                "--trusted".into(),
                trusted_file.clone().into(),
            ],
            work: work.to_path_buf(),
            child: None,
        };
        p.spawn()?;
        procs.push(p);
    }
    Ok(Cluster {
        hub_url,
        trusted_file,
        hub_dir,
        warden_dirs,
        backend: crate::Backend::Processes(Running { procs }),
    })
}
