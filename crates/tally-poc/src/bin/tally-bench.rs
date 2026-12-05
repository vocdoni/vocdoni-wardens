//! `tally-bench [--n <ballots, default the capacity>] [--lanes <L>] [--threads <t>] [--max-gb <GB>]`:
//! proves and verifies one middle chunk (both ends committed) of random honest ballots and prints
//! its costs. More than one thread needs `--features parallel`; P8 needs `fri-p8`.

use std::time::Instant;

use circuit::config::{LOG_BLOWUP, PROFILE};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tally_poc::chunk::{
    CHUNK_CAPACITY, Statement, TALLY_BATCH_POW_BITS, decode_chunk, encode_chunk,
};
use tally_poc::native::{
    BallotPublic, ChunkEnd, ChunkPublic, ChunkWitness, add, check_chunk, chunk_inputs, commit,
    context_t, random_ballots, set_digest, share,
};
use tally_poc::table::TallyTable;

const WARDEN: u8 = 3;

struct Args {
    n: usize,
    lanes: usize,
    threads: Option<usize>,
    max_gb: f64,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        n: CHUNK_CAPACITY,
        lanes: 2,
        threads: None,
        max_gb: 20.0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or(format!("{flag} needs a value"))?;
        let bad = || format!("bad value for {flag}: {v}");
        match flag.as_str() {
            "--n" => a.n = v.parse().map_err(|_| bad())?,
            "--lanes" => a.lanes = v.parse().map_err(|_| bad())?,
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
    // Fields 14 and 15 of stat; `rest` starts at field 3.
    (f.get(11).unwrap_or(&0) + f.get(12).unwrap_or(&0)) as f64 / 100.0
}

/// Chunk 1 of 3 over `n` random ballots: `C_1` in, `C_2` out.
fn middle_chunk(rng: &mut StdRng, n: usize, lanes: usize) -> (ChunkPublic, ChunkWitness) {
    let ballots = random_ballots(rng, WARDEN, lanes, n);
    let mut salt = || {
        let mut r = [0u8; 32];
        rng.fill_bytes(&mut r);
        r
    };
    let (eid, r_in, r_out) = (salt(), salt(), salt());
    let entries: Vec<BallotPublic> = ballots.iter().map(|b| b.public.clone()).collect();
    let t = context_t(&eid, WARDEN, &set_digest(lanes, &entries), 3);
    let s_in: Vec<u64> = (0..lanes as u64).map(|l| 1000 + l).collect();
    let mut s_out = s_in.clone();
    for b in &ballots {
        let (_, masks) = tally_poc::native::open(WARDEN, &b.key, &b.public.ctx, lanes);
        let s: Vec<u64> = (b.public.e.iter().zip(&masks))
            .map(|(&e, &m)| share(e, m))
            .collect();
        s_out = add(&s_out, &s);
    }
    let p = ChunkPublic {
        warden: WARDEN,
        lanes,
        t,
        k: 1,
        chunks: 3,
        ballots: entries,
        c_in: Some(commit(WARDEN, &t, 1, &s_in, &r_in)),
        end: ChunkEnd::Commit(commit(WARDEN, &t, 2, &s_out, &r_out)),
    };
    let w = ChunkWitness {
        keys: ballots.iter().map(|b| b.key).collect(),
        s_in,
        r_in,
        s_out,
        r_out,
    };
    (p, w)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = args()?;
    if a.n == 0 || a.n > CHUNK_CAPACITY {
        return Err(format!("--n must be in 1..={CHUNK_CAPACITY}, the chunk capacity").into());
    }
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
    let mut rng = StdRng::seed_from_u64(a.n as u64 ^ (a.lanes as u64) << 32);
    let (p, w) = middle_chunk(&mut rng, a.n, a.lanes);

    let st = Statement::new(&p, CHUNK_CAPACITY)?;
    let widths: Vec<usize> = (st.tables.iter())
        .map(p3_air::BaseAir::<tally_poc::Val>::width)
        .collect();
    // Main LDE: ZK doubles each trace, then the blow-up; Goldilocks elements are 8 bytes.
    let lde_gb = (st.heights.iter().zip(&widths))
        .map(|(h, w)| (h * w * 8 * 2) << LOG_BLOWUP)
        .sum::<usize>() as f64
        / 1e9;
    let bits = tally_poc::security::bits(&st);
    println!(
        "profile {PROFILE} (tally batch PoW {TALLY_BATCH_POW_BITS}), n {}, L {}, threads {threads}, \
         parallel {}",
        a.n,
        a.lanes,
        cfg!(feature = "parallel")
    );
    for (t, (h, w)) in st.tables.iter().zip(st.heights.iter().zip(&widths)) {
        let name = match t {
            TallyTable::Tally(_) => "T_tally",
            TallyTable::Keccak(_) => "T_keccak",
        };
        println!("  {name}: {h} rows x {w} columns");
    }
    println!("  security: {bits}");
    println!("  main LDE estimate: {lde_gb:.2} GB");
    if lde_gb > a.max_gb {
        return Err(format!("estimated {lde_gb:.1} GB over --max-gb {}", a.max_gb).into());
    }

    let (t0, c0) = (Instant::now(), cpu_s());
    check_chunk(&p, &w)?;
    let inputs = chunk_inputs(&p, &w);
    let t_check = t0.elapsed().as_secs_f64();
    let pd = st.setup()?;
    let t_setup = t0.elapsed().as_secs_f64() - t_check;
    let mut traces = st.traces(&inputs);
    let t_trace = t0.elapsed().as_secs_f64() - t_check - t_setup;
    let proof = st.prove(&pd, &mut traces)?;
    let bytes = encode_chunk(&proof)?;
    let (prove_s, prove_cpu) = (t0.elapsed().as_secs_f64(), cpu_s() - c0);
    let t_stark = prove_s - t_check - t_setup - t_trace;
    drop((traces, pd, proof));
    let prove_hwm = status_kb("VmHWM:");

    let (t1, c1) = (Instant::now(), cpu_s());
    let vst = Statement::new(&p, CHUNK_CAPACITY)?;
    let vd = vst.setup()?;
    let v_setup = t1.elapsed().as_secs_f64();
    vst.verify(&vd.common, &decode_chunk(&bytes)?)?;
    let (verify_s, verify_cpu) = (t1.elapsed().as_secs_f64(), cpu_s() - c1);

    println!(
        "  prove {prove_s:.3} s wall, {prove_cpu:.2} s cpu (check {t_check:.3}, setup \
         {t_setup:.3}, traces {t_trace:.3}, stark {t_stark:.3})"
    );
    println!(
        "  verify {verify_s:.3} s wall, {verify_cpu:.2} s cpu (setup {v_setup:.3}, stark {:.3})",
        verify_s - v_setup
    );
    println!("  proof {} bytes", bytes.len());
    println!(
        "  peak RSS {:.2} GB after proving, {:.2} GB overall",
        prove_hwm as f64 / 1e6,
        status_kb("VmHWM:") as f64 / 1e6
    );
    // One line per run for the README table.
    println!(
        "ROW|{PROFILE}|{}|{}|{threads}|{prove_s:.3}|{prove_cpu:.2}|{verify_s:.3}|{v_setup:.3}|{}|{:.2}|{}|{}|{:.2}",
        a.n,
        a.lanes,
        bytes.len(),
        status_kb("VmHWM:") as f64 / 1e6,
        st.heights[0],
        st.heights[1],
        bits.conjectured,
    );
    Ok(())
}
