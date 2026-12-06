//! `selection-bench [--n <entries>] [--nu <ν>] [--theta <θ>] [--census <voters>] [--threads <t>]
//! [--max-gb <GB>]`: proves and verifies the selection of a random honest log (revotes, about one
//! dummy entry in eight, one exclusion in a hundred) at the protocol capacities and prints its
//! costs. More than one thread needs `--features parallel`; P8 needs `fri-p8`.

use std::time::Instant;

use circuit::config::{LOG_BLOWUP, PROFILE};
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use selection::native::{
    Opening, SelectionPublic, SelectionWitness, flag_tag, handle, masked_flags, select,
};
use selection::plan::{Caps, ChunkPublic, Range, perms, ranges};
use selection::proof::{SELECTION_BATCH_POW_BITS, Statement};
use selection::{prove_selection, verify_selection};

struct Args {
    n: usize,
    nu: u8,
    theta: u8,
    census: Option<usize>,
    threads: Option<usize>,
    max_gb: f64,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        n: 256,
        nu: 5,
        theta: 3,
        census: None,
        threads: None,
        max_gb: 20.0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or(format!("{flag} needs a value"))?;
        let bad = || format!("bad value for {flag}: {v}");
        match flag.as_str() {
            "--n" => a.n = v.parse().map_err(|_| bad())?,
            "--nu" => a.nu = v.parse().map_err(|_| bad())?,
            "--theta" => a.theta = v.parse().map_err(|_| bad())?,
            "--census" => a.census = Some(v.parse().map_err(|_| bad())?),
            "--threads" => a.threads = Some(v.parse().map_err(|_| bad())?),
            "--max-gb" => a.max_gb = v.parse().map_err(|_| bad())?,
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

/// `n` entries over `census` voters (each voting one to three times) and `n / 8` dummy entries.
fn log(
    rng: &mut StdRng,
    n: usize,
    census: usize,
    nu: u8,
    theta: u8,
) -> (SelectionPublic, SelectionWitness) {
    let dummies = (n / 8).max(1);
    let mut cen: Vec<[u8; 32]> = (0..census).map(|_| rng.random()).collect();
    let mut dum: Vec<[u8; 32]> = (0..dummies).map(|_| rng.random()).collect();
    cen.sort_unstable();
    dum.sort_unstable();
    let eid: [u8; 32] = rng.random();
    let openings: Vec<Opening> = (0..n)
        .map(|k| {
            let voter_id = if k % 8 == 7 {
                dum[rng.random_range(0..dummies)]
            } else {
                cen[rng.random_range(0..census.min(n / 2 + 1))]
            };
            Opening {
                voter_id,
                rho: rng.random(),
            }
        })
        .collect();
    let keys: Vec<[u8; 32]> = (0..nu).map(|_| rng.random()).collect();
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let w = SelectionWitness {
        openings,
        flag_keys: keys.clone(),
        coef_seed: seed,
    };
    let mut p = SelectionPublic {
        eid,
        handles: (w.openings.iter())
            .map(|o| handle(&eid, &o.voter_id, &o.rho))
            .collect(),
        ords: (0..n as u32).map(|k| 2 * k + 1).collect(),
        excluded: (0..n as u32).filter(|k| k % 100 == 50).collect(),
        census: cen,
        dummies: dum,
        nu,
        theta,
        flag_tags: (1..=nu)
            .map(|i| flag_tag(i, &keys[usize::from(i) - 1]))
            .collect(),
        flags: vec![0; n * usize::from(nu)],
        min_selected: 0,
    };
    let vids: Vec<[u8; 32]> = w.openings.iter().map(|o| o.voter_id).collect();
    let s = select(&p, &vids).expect("an enrolled log");
    p.flags = masked_flags(p.nu(), p.theta(), &keys, &w.coef_seed, &s.b);
    (p, w)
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
    let census = a.census.unwrap_or(a.n.max(8));
    let mut rng = StdRng::seed_from_u64(a.n as u64 ^ u64::from(a.nu) << 32);
    let (p, w) = log(&mut rng, a.n, census, a.nu, a.theta);
    p.check()?;

    let nu = usize::from(a.nu);
    let caps = Caps::protocol(nu);
    let table = p.census.len() + p.dummies.len();
    let rs = ranges(p.n(), table, caps);
    let m = rs.len();
    // The fullest chunk's shape: the first chunk's lists, as a middle chunk unless it is alone.
    let r = Range {
        e0: 0,
        e1: caps.entries.min(p.n()),
        c0: 0,
        c1: caps.census.min(table),
    };
    let cp = ChunkPublic::new(
        &p,
        &r,
        usize::from(m > 1),
        if m > 1 { 3 } else { 1 },
        &p.table(),
        &p.excluded_bits(),
        [1; 32],
        [2; 32],
        (m > 1).then_some([3; 32]),
        (m > 1).then_some([4; 32]),
        (m == 1).then_some(0),
    );
    let st = Statement::new(cp)?;
    let widths: Vec<usize> = (st.tables.iter())
        .map(p3_air::BaseAir::<selection::Val>::width)
        .collect();
    let lde_gb = (st.heights.iter().zip(&widths))
        .map(|(h, w)| (h * w * 8 * 2) << LOG_BLOWUP)
        .sum::<usize>() as f64
        / 1e9;
    let bits = selection::security::bits(&st);
    println!(
        "profile {PROFILE} (selection batch PoW {SELECTION_BATCH_POW_BITS}), N {}, nu {nu}, theta {}, \
         census {census} + {} dummies, threads {threads}, parallel {}",
        p.n(),
        a.theta,
        p.dummies.len(),
        cfg!(feature = "parallel")
    );
    println!(
        "  chunks {m} (capacity {} entries, {} table rows); fullest chunk {} perms, heights {:?}",
        caps.entries,
        caps.census,
        perms(r.e1, r.c1, nu, m > 1, m > 1),
        st.heights
    );
    println!("  security (fullest chunk): {bits}");
    println!("  main LDE estimate per chunk: {lde_gb:.2} GB");
    if lde_gb > a.max_gb {
        return Err(format!("estimated {lde_gb:.1} GB over --max-gb {}", a.max_gb).into());
    }

    let (t0, c0) = (Instant::now(), cpu_s());
    let proof = prove_selection(&p, &w)?;
    let (prove_s, prove_cpu) = (t0.elapsed().as_secs_f64(), cpu_s() - c0);
    let prove_hwm = status_kb("VmHWM:");
    let (t1, c1) = (Instant::now(), cpu_s());
    let n_sel = verify_selection(&p, &proof)?;
    let (verify_s, verify_cpu) = (t1.elapsed().as_secs_f64(), cpu_s() - c1);

    // `prove_selection` verifies its own blob before returning it.
    println!(
        "  prove {prove_s:.3} s wall, {prove_cpu:.2} s cpu (with its own verification); \
         {:.3} s cpu per chunk",
        prove_cpu / m as f64
    );
    println!("  verify {verify_s:.3} s wall, {verify_cpu:.2} s cpu");
    println!(
        "  proof {} bytes ({:.2} MB per chunk), n_selected {n_sel}",
        proof.len(),
        proof.len() as f64 / 1e6 / m as f64
    );
    println!("  peak RSS {:.2} GB", prove_hwm as f64 / 1e6);
    println!(
        "ROW|{PROFILE}|{}|{nu}|{}|{threads}|{m}|{prove_s:.2}|{prove_cpu:.1}|{verify_s:.3}|{}|{:.2}|{:.2}",
        p.n(),
        a.theta,
        proof.len(),
        prove_hwm as f64 / 1e6,
        bits.conjectured,
    );
    Ok(())
}
