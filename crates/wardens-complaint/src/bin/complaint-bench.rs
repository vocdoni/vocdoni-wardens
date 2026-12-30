//! `complaint-bench [--threads <t>] [--kind seed|malformed] [--runs <n>]`: proves and verifies
//! one complaint of a fixed warden key and prints its costs. More than one thread needs
//! `--features parallel`.

use std::time::Instant;

use wardens_complaint::native::{PublicKey, encrypt, g, stream_seed};
use wardens_complaint::proof::{COMPLAINT, Public, Statement};
use wardens_complaint::{Claim, prove_complaint, verify_complaint};
use wardens_crypto::{KemDecapsKey, KemSeed};

struct Args {
    threads: Option<usize>,
    malformed: bool,
    runs: usize,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        threads: None,
        malformed: false,
        runs: 3,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or(format!("{flag} needs a value"))?;
        let bad = || format!("bad value for {flag}: {v}");
        match flag.as_str() {
            "--threads" => a.threads = Some(v.parse().map_err(|_| bad())?),
            "--kind" => {
                a.malformed = match v.as_str() {
                    "seed" => false,
                    "malformed" => true,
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
    let pk = PublicKey::from_bytes(&ek)?;
    // FIPS 203 Algorithm 17 with m = 7^32: (K, r) = G(m || H(ek)), ct = K-PKE.Encrypt(ek, m, r).
    let m = [7u8; 32];
    let (k, r) = g(&m, &pk.h_ek);
    let mut ct = encrypt(&pk, &m, &r);
    let (index, ctx) = (3u8, [0xC7u8; 32]);
    let claim = if a.malformed {
        ct.iter_mut()
            .enumerate()
            .for_each(|(i, b)| *b = (i * 131 + 7) as u8);
        Claim::Malformed
    } else {
        Claim::Seed(stream_seed(&k, &ctx, index))
    };

    let p = Public::new(&ek, &ct, index, &ctx, &claim)?;
    let st = Statement::new(&p)?;
    let bits = wardens_complaint::security::bits(&st)?;
    println!(
        "profile {} ({} queries, query / commit / batch PoW {} / {} / {}), kind {}, threads \
         {threads}, parallel {}, H(ek) {:02x?}",
        COMPLAINT.fri.name,
        COMPLAINT.fri.num_queries,
        COMPLAINT.fri.query_pow_bits,
        COMPLAINT.fri.commit_pow_bits,
        COMPLAINT.batch_pow_bits,
        if a.malformed { "malformed" } else { "seed" },
        cfg!(feature = "parallel"),
        &pk.h_ek[..4],
    );
    for (t, h) in st.tables.iter().zip(&st.heights) {
        let w = p3_air::BaseAir::<wardens_complaint::Val>::width(t);
        println!("  {}: {h} rows x {w} columns", name(t));
    }
    println!("  security: {bits}");

    let (mut prove_s, mut verify_s, mut bytes) = (Vec::new(), Vec::new(), 0);
    for _ in 0..a.runs {
        let t0 = Instant::now();
        let (proved, proof) = prove_complaint(&seed, &ek, &ct, index, &ctx)?;
        prove_s.push(t0.elapsed().as_secs_f64());
        if proved != claim {
            return Err("the prover's claim is not the expected one".into());
        }
        let t1 = Instant::now();
        verify_complaint(&ek, &ct, index, &ctx, &claim, &proof)?;
        verify_s.push(t1.elapsed().as_secs_f64());
        bytes = proof.len();
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    };
    // The first verification builds the setup; the next ones of the same statement reuse it.
    let cold = verify_s[0];
    let mut rest = verify_s.get(1..).unwrap_or_default().to_vec();
    let warm = if rest.is_empty() {
        cold
    } else {
        med(&mut rest)
    };
    let (ps, vs) = (med(&mut prove_s), cold);
    let rss = status_kb("VmHWM:") as f64 / 1e6;
    println!(
        "  prove {ps:.3} s (median of {}), verify {vs:.3} s cold, {warm:.3} s with the setup cached",
        a.runs
    );
    println!("  proof {bytes} bytes, peak RSS {rss:.2} GB");
    println!(
        "ROW|{}|{threads}|{ps:.3}|{vs:.3}|{bytes}|{rss:.2}|{:.2}|{:.2}|{:.2}|{:.2}",
        COMPLAINT.fri.name,
        bits.conjectured,
        bits.proven[0].weakest,
        bits.proven[1].weakest,
        bits.proven[2].weakest
    );
    Ok(())
}

fn name(t: &wardens_complaint::table::CplTable) -> &'static str {
    match t {
        wardens_complaint::table::CplTable::Cpoly(_) => "T_cpoly",
        wardens_complaint::table::CplTable::Hash(_) => "T_hash",
        wardens_complaint::table::CplTable::Keccak(_) => "T_keccak",
    }
}
