//! In-process mode: the hub and the wardens run as tasks of this process through the daemons' own
//! `start` functions (ballot STARK validator and complaint proofs, no test hooks).
use std::path::Path;

use anyhow::{Context, Result};
use clap::Parser;
use wardens_daemons::hub::{self, Hub, HubArgs};
use wardens_daemons::warden::{self, RunArgs, Warden};
use wardens_node::identity;

use crate::metrics::{OpenTime, WardenBodies};
use crate::{Cluster, ClusterOpts, hub_argv, write_lists};

pub struct Running {
    hub: Hub,
    wardens: Vec<Warden>,
}

impl Running {
    /// Sums the counters of every running warden (`WardenHandle::metrics`).
    pub fn open_time(&self) -> Option<OpenTime> {
        let (mut n, mut ns) = (0u64, 0u64);
        for w in &self.wardens {
            let s = w.warden.metrics();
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

    /// The body counters of every running warden, summed.
    pub fn bodies(&self) -> WardenBodies {
        let mut b = WardenBodies::default();
        for w in &self.wardens {
            b.add(&w.warden.metrics());
        }
        b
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

    // The daemons' own start-up, so this backend runs the binaries' validator and proofs.
    let args = HubArgs::parse_from(hub_argv(work, opts, "127.0.0.1:0"));
    let hub = hub::start(&args).await.context("starting hub")?;
    let hub_url = format!("http://{}", hub.addr());

    let mut wardens = Vec::new();
    for dir in &warden_dirs {
        let run = RunArgs {
            data_dir: dir.clone(),
            hub: hub_url.clone(),
            trusted: trusted_file.clone(),
            reconcile_secs: None,
            http_timeout_secs: None,
            proving_slots: None,
            progress_interval_secs: None,
            body_mirror: Vec::new(),
        };
        wardens.push(warden::start(&run).await.context("starting warden")?);
    }
    Ok(Cluster {
        hub_url,
        trusted_file,
        hub_dir,
        warden_dirs,
        backend: crate::Backend::InProcess(Running { hub, wardens }),
    })
}
