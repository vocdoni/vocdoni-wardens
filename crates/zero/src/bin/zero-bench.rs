//! `zero-bench [--nu <ν>] [--theta <θ>] [--lanes <L>] [--threads <t>]`: deals one zero package,
//! proves and verifies it and prints its costs. More than one thread needs `--features
//! parallel`; P8 needs `fri-p8`.

use std::time::Instant;

use circuit::config::PROFILE;
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_crypto::{KemDecapsKey, KemSeed};
use zero::native::ZeroPublic;
use zero::proof::Statement;
use zero::{ZeroParams, deal_zero, prove_zero, verify_zero};

struct Args {
    nu: u8,
    theta: u8,
    lanes: u8,
    threads: Option<usize>,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        nu: 16,
        theta: 6,
        lanes: 2,
        threads: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or(format!("{flag} needs a value"))?;
        let bad = || format!("bad value for {flag}: {v}");
        match flag.as_str() {
            "--nu" => a.nu = v.parse().map_err(|_| bad())?,
            "--theta" => a.theta = v.parse().map_err(|_| bad())?,
            "--lanes" => a.lanes = v.parse().map_err(|_| bad())?,
            "--threads" => a.threads = Some(v.parse().map_err(|_| bad())?),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    Ok(a)
}

/// A `/proc/self/status` field in kB.
fn status_kb(field: &str) -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find_map(|l| {
            l.strip_prefix(field)?
                .trim()
                .strip_suffix("kB")?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// User plus system CPU seconds of this process (`/proc/self/stat`, 100 ticks a second).
fn cpu_s() -> f64 {
    let s = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = s.rsplit_once(')').map_or("", |(_, r)| r);
    let f: Vec<u64> = rest
        .split_whitespace()
        .map(|x| x.parse().unwrap_or(0))
        .collect();
    (f.get(11).unwrap_or(&0) + f.get(12).unwrap_or(&0)) as f64 / 100.0
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = args()?;
    #[cfg(feature = "parallel")]
    if let Some(t) = a.threads {
        rayon::ThreadPoolBuilder::new()
            .num_threads(t)
            .build_global()?;
    }
    #[cfg(not(feature = "parallel"))]
    if a.threads.is_some_and(|t| t != 1) {
        return Err("built without the parallel feature: one thread only".into());
    }
    let threads = p3_maybe_rayon::prelude::current_num_threads();
    let params = ZeroParams {
        eid: [0xB7; 32],
        nu: a.nu,
        theta: a.theta,
        lanes: a.lanes,
    };
    params.check()?;
    let mut rng = StdRng::seed_from_u64(u64::from(a.nu) << 16 | u64::from(a.theta));
    let eks: Vec<_> = (0..a.nu)
        .map(|_| KemDecapsKey::from_seed(&KemSeed::generate(&mut rng)).encaps_key())
        .collect();
    let (package, w) = deal_zero(&params, 1, &eks, &mut rng)?;
    let st = Statement::new(&params, &ZeroPublic::from_package(&params, 1, &package)?)?;
    println!(
        "profile {PROFILE}, nu {}, theta {} (degree {}), L {}, threads {threads}",
        a.nu,
        a.theta,
        params.degree(),
        a.lanes
    );
    println!(
        "  heights {:?}, package {} bytes, security: {}",
        st.heights,
        package.len(),
        st.bits()
    );

    // `prove_zero` includes the native check and a verification of its own proof.
    let (t0, c0) = (Instant::now(), cpu_s());
    let proof = prove_zero(&params, 1, &package, &w)?;
    let (prove_s, prove_cpu) = (t0.elapsed().as_secs_f64(), cpu_s() - c0);
    let (t1, c1) = (Instant::now(), cpu_s());
    verify_zero(&params, 1, &package, &proof)?;
    let (verify_s, verify_cpu) = (t1.elapsed().as_secs_f64(), cpu_s() - c1);
    let rss = status_kb("VmHWM:") as f64 / 1e6;
    println!("  prove {prove_s:.3} s wall, {prove_cpu:.2} s cpu (self-check included)");
    println!("  verify {verify_s:.3} s wall, {verify_cpu:.2} s cpu");
    println!("  proof {} bytes, peak RSS {rss:.2} GB", proof.len());
    println!(
        "ROW|{PROFILE}|{}|{}|{}|{threads}|{prove_s:.3}|{prove_cpu:.2}|{verify_s:.3}|{}|{rss:.2}|{:.2}",
        a.nu,
        a.theta,
        a.lanes,
        proof.len(),
        st.bits().conjectured
    );
    Ok(())
}
