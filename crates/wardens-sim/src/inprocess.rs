//! In-process mode: the hub and the wardens run as tasks of this process through the public
//! `wardens_hub::run` / `wardens_node::run` entry points (default features, no test hooks).
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use wardens_hub::{HubConfig, HubHandle, RegisteredWarden};
use wardens_node::{WardenConfig, WardenHandle, identity};
use wardens_protocol::params::TrustedWardens;

use crate::metrics::OpenTime;
use crate::{Cluster, ClusterOpts, write_lists};

pub struct Running {
    hub: HubHandle,
    wardens: Vec<WardenHandle>,
}

impl Running {
    /// Sums the counters of every running warden (`WardenHandle::metrics`).
    pub fn open_time(&self) -> Option<OpenTime> {
        let (mut n, mut ns) = (0u64, 0u64);
        for w in &self.wardens {
            let s = w.metrics();
            n += s.packages_opened;
            ns += s.open_ns_total;
        }
        (n > 0).then(|| OpenTime {
            label: "WardenHandle::metrics, all wardens, the custody check; the tally re-open is not counted".into(),
            packages: n,
            mean_us: ns as f64 / n as f64 / 1000.0,
            p50_us: None,
            p95_us: None,
        })
    }

    pub async fn shutdown(self) {
        for w in self.wardens {
            w.shutdown().await;
        }
        self.hub.shutdown().await;
    }
}

pub async fn start(work: &Path, opts: &ClusterOpts) -> Result<Cluster> {
    let hub_dir = work.join("hub");
    let mut keys = Vec::new();
    let mut warden_dirs = Vec::new();
    for i in 1..=opts.nu {
        let dir = work.join(format!("warden-{i}"));
        std::fs::create_dir_all(&dir)?;
        // Same key file `warden keygen` creates; the node reloads it.
        let sk = identity::load_or_create(&dir).context("warden identity key")?;
        keys.push(sk.public_key());
        warden_dirs.push(dir);
    }
    let trusted_file = write_lists(work, &keys)?;
    let trusted = TrustedWardens::from_public_keys(keys.iter().copied()).context("trusted set")?;

    let registry: Vec<RegisteredWarden> = keys
        .iter()
        .enumerate()
        .map(|(i, pk)| RegisteredWarden {
            slh_pk: *pk,
            display_name: format!("warden-{}", i + 1),
        })
        .collect();
    let listen = "127.0.0.1:0".parse().context("listen address")?;
    let mut hub_cfg = HubConfig::with_defaults(listen, hub_dir.clone(), registry);
    hub_cfg.max_batch = hub_cfg.max_batch.max(opts.batch);
    // The simulator's organizers are throwaway keys.
    hub_cfg.allow_any_organizer = true;
    hub_cfg.timeouts.ack_timeout = Duration::from_secs(opts.ack_timeout_secs);
    hub_cfg.timeouts.partial_grace = Duration::from_secs(opts.partial_grace_secs);
    let hub = wardens_hub::run(hub_cfg).await.context("starting hub")?;
    let hub_url = format!("http://{}", hub.addr);

    let mut wardens = Vec::new();
    for dir in &warden_dirs {
        let cfg = WardenConfig::with_defaults(hub_url.clone(), dir.clone(), trusted.clone());
        wardens.push(wardens_node::run(cfg).await.context("starting warden")?);
    }
    Ok(Cluster {
        hub_url,
        trusted_file,
        hub_dir,
        warden_dirs,
        backend: crate::Backend::InProcess(Running { hub, wardens }),
    })
}
