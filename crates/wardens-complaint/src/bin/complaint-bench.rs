//! `complaint-bench [--threads <t>] [--kind wrong-h|garbage] [--runs <n>]`: proves and verifies
//! one complaint of a fixed warden key and prints its costs. More than one thread needs
//! `--features parallel`; P8 needs `fri-p8`.

use std::time::Instant;

use circuit::config::PROFILE;
use complaint::native::{PublicKey, stream_h};
use complaint::proof::{COMPLAINT_BATCH_POW_BITS, Public, Statement};
use complaint::{prove_complaint, verify_complaint};
use ml_kem::{EncapsulationKey, MlKem768};
use wardens_crypto::{KemDecapsKey, KemSeed};

struct Args {
    threads: Option<usize>,
    garbage: bool,
    runs: usize,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        threads: None,
        garbage: false,
        runs: 3,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or(format!("{flag} needs a value"))?;
        let bad = || format!("bad value for {flag}: {v}");
        match flag.as_str() {
            "--threads" => a.threads = Some(v.parse().map_err(|_| bad())?),
            "--kind" => {
                a.garbage = match v.as_str() {
                    "wrong-h" => false,
                    "garbage" => true,
                    _ => return Err(bad()),
                }
            }
            "--runs" => a.runs = v.parse().map_err(|_| bad())?,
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

    let seed = KemSeed::from_bytes(&[0x42; 64]);
    let ek = KemDecapsKey::from_seed(&seed).encaps_key().to_bytes();
    let ml_ek = EncapsulationKey::<MlKem768>::new(&ek.as_slice().try_into()?)?;
    let (ct, key) = ml_ek.encapsulate_deterministic(&[7u8; 32].into());
    let mut ct = ct.to_vec();
    let (index, ctx) = (3u8, [0xC7u8; 32]);
    let mut k = [0u8; 32];
    k.copy_from_slice(key.as_slice());
    let mut h = stream_h(&k, &ctx, index);
    if a.garbage {
        ct.iter_mut()
            .enumerate()
            .for_each(|(i, b)| *b = (i * 131 + 7) as u8);
    } else {
        h[0] ^= 1;
    }

    let p = Public::new(&ek, &ct, index, &ctx, &h)?;
    let st = Statement::new(&p)?;
    let bits = complaint::security::bits(&st);
    let pk = PublicKey::from_bytes(&ek)?;
    println!(
        "profile {PROFILE} (complaint batch PoW {COMPLAINT_BATCH_POW_BITS}), kind {}, threads \
         {threads}, parallel {}, H(ek) {:02x?}",
        if a.garbage { "garbage" } else { "wrong-h" },
        cfg!(feature = "parallel"),
        &pk.h_ek[..4],
    );
    for (t, h) in st.tables.iter().zip(&st.heights) {
        let w = p3_air::BaseAir::<complaint::Val>::width(t);
        println!("  {}: {h} rows x {w} columns", name(t));
    }
    println!("  security: {bits}");

    let (mut prove_s, mut verify_s, mut bytes) = (Vec::new(), Vec::new(), 0);
    for _ in 0..a.runs {
        let t0 = Instant::now();
        let proof = prove_complaint(&seed, &ek, &ct, index, &ctx, &h)?;
        prove_s.push(t0.elapsed().as_secs_f64());
        let t1 = Instant::now();
        verify_complaint(&ek, &ct, index, &ctx, &h, &proof)?;
        verify_s.push(t1.elapsed().as_secs_f64());
        bytes = proof.len();
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    let (ps, vs) = (med(&mut prove_s), med(&mut verify_s));
    let rss = status_kb("VmHWM:") as f64 / 1e6;
    println!(
        "  prove {ps:.3} s, verify {vs:.3} s (medians of {})",
        a.runs
    );
    println!("  proof {bytes} bytes, peak RSS {rss:.2} GB");
    println!(
        "ROW|{PROFILE}|{threads}|{ps:.3}|{vs:.3}|{bytes}|{rss:.2}|{:.2}",
        bits.conjectured
    );
    Ok(())
}

fn name(t: &complaint::table::CplTable) -> &'static str {
    match t {
        complaint::table::CplTable::Cpoly(_) => "T_cpoly",
        complaint::table::CplTable::Hash(_) => "T_hash",
        complaint::table::CplTable::Keccak(_) => "T_keccak",
    }
}
