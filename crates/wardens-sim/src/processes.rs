//! Multi-process mode: the hub and every warden are separate OS processes started from the
//! release binaries (`wardens-hub`, `warden`).
use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::process::{Child, Command};

use crate::{Cluster, ClusterOpts, write_lists};

pub struct Running {
    children: Vec<(String, Child)>,
}

impl Running {
    /// SIGTERM (graceful shutdown of both binaries), then wait; kill if it does not exit.
    pub async fn shutdown(mut self) {
        for (name, child) in self.children.iter_mut().rev() {
            if let Some(pid) = child.id() {
                let _ = Command::new("kill")
                    .args(["-TERM", &pid.to_string()])
                    .status()
                    .await;
            }
            let wait = tokio::time::timeout(std::time::Duration::from_secs(20), child.wait());
            if wait.await.is_err() {
                tracing::warn!(%name, "did not exit after SIGTERM, killing");
                let _ = child.kill().await;
            }
        }
    }
}

fn free_port() -> Result<u16> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").context("finding a free port")?;
    Ok(l.local_addr()?.port())
}

fn log_file(work: &Path, name: &str) -> Result<Stdio> {
    Ok(Stdio::from(std::fs::File::create(
        work.join(format!("{name}.log")),
    )?))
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
    let mut children = Vec::new();
    let hub = Command::new(hub_bin)
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .arg("--data-dir")
        .arg(&hub_dir)
        .arg("--registry")
        .arg(&registry)
        .arg("--max-batch")
        .arg(opts.batch.max(512).to_string())
        .arg("--ack-timeout-secs")
        .arg(opts.ack_timeout_secs.to_string())
        .arg("--partial-grace-secs")
        .arg(opts.partial_grace_secs.to_string())
        .stdout(log_file(work, "hub")?)
        .stderr(Stdio::from(std::fs::File::create(
            work.join("hub.err.log"),
        )?))
        .kill_on_drop(true)
        .spawn()
        .context("spawning hub")?;
    children.push(("hub".to_string(), hub));
    crate::wait_health(&hub_url).await?;
    for (i, dir) in warden_dirs.iter().enumerate() {
        let name = format!("warden-{}", i + 1);
        let child = Command::new(warden_bin)
            .arg("run")
            .arg("--data-dir")
            .arg(dir)
            .arg("--hub")
            .arg(&hub_url)
            .arg("--trusted")
            .arg(&trusted_file)
            .stdout(log_file(work, &name)?)
            .stderr(Stdio::from(std::fs::File::create(
                work.join(format!("{name}.err.log")),
            )?))
            .kill_on_drop(true)
            .spawn()
            .with_context(|| format!("spawning {name}"))?;
        children.push((name, child));
    }
    Ok(Cluster {
        hub_url,
        trusted_file,
        hub_dir,
        warden_dirs,
        backend: crate::Backend::Processes(Running { children }),
    })
}
