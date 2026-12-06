//! `tally-bench [--relation v1|v2] [--n <entries, default the capacity>] [--lanes <L>] [--threads <t>]
//! [--max-gb <GB>]`: proves and verifies one middle chunk (both ends committed) of random honest
//! ballots and prints its costs. More than one thread needs `--features parallel`; P8 needs `fri-p8`.

use std::time::Instant;

use circuit::config::Config;
use circuit::config::{LOG_BLOWUP, PROFILE};
use p3_batch_stark::ProverData;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tally_poc::chunk::{
    CHUNK_CAPACITY, Statement, TALLY_PROFILE, TallyError, decode_chunk, encode_chunk,
};
use tally_poc::native::{
    BallotPublic, ChunkEnd, ChunkPublic, ChunkWitness, add, check_chunk, chunk_inputs, commit,
    context_t, random_ballots, set_digest, share,
};
use tally_poc::table::TallyTable;
use tally_poc::v2;

const WARDEN: u8 = 3;

struct Args {
    v2: bool,
    n: usize,
    lanes: usize,
    threads: Option<usize>,
    max_gb: f64,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        v2: false,
        n: 0,
        lanes: 2,
        threads: None,
        max_gb: 20.0,
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let v = it.next().ok_or(format!("{flag} needs a value"))?;
        let bad = || format!("bad value for {flag}: {v}");
        match flag.as_str() {
            "--relation" => {
                a.v2 = match v.as_str() {
                    "v1" => false,
                    "v2" => true,
                    _ => return Err(bad()),
                }
            }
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

/// Chunk 1 of 3 of relation v2 over `n` random entries at consecutive positions from 0.
fn middle_chunk_v2(
    rng: &mut StdRng,
    n: usize,
    lanes: usize,
) -> (v2::native::ChunkPublic, v2::native::ChunkWitness) {
    let ballots = random_ballots(rng, WARDEN, lanes, n);
    let mut salt = || {
        let mut r = [0u8; 32];
        rng.fill_bytes(&mut r);
        r
    };
    let (eid, kf, r_in, r_out) = (salt(), salt(), salt(), salt());
    let t = v2::native::context_t(&eid, WARDEN, &salt(), 3);
    let items: Vec<v2::native::Item> = (0u32..)
        .zip(&ballots)
        .map(|(pos, b)| v2::native::Item::Log {
            pos,
            ballot: b.public.clone(),
            flag: v2::native::masked_flag(WARDEN, &kf, pos, u64::from(pos % 2)),
        })
        .collect();
    let s_in: Vec<u64> = (0..lanes as u64).map(|l| 1000 + l).collect();
    let mut p = v2::native::ChunkPublic {
        warden: WARDEN,
        lanes,
        t,
        hf: v2::native::flag_tag(WARDEN, &kf),
        k: 1,
        chunks: 3,
        items,
        c_in: Some(commit(WARDEN, &t, 1, &s_in, &r_in)),
        end: ChunkEnd::Commit([0; 32]),
    };
    let mut s_out = s_in.clone();
    for (it, b) in p.items.iter().zip(&ballots) {
        let (_, masks) = tally_poc::native::open(WARDEN, &b.key, &b.public.ctx, lanes);
        let f = v2::native::weight(WARDEN, &kf, it);
        let s: Vec<u64> = (b.public.e.iter().zip(&masks))
            .map(|(&e, &m)| mul(f, share(e, m)))
            .collect();
        s_out = add(&s_out, &s);
    }
    p.end = ChunkEnd::Commit(commit(WARDEN, &t, 2, &s_out, &r_out));
    let w = v2::native::ChunkWitness {
        kf,
        keys: ballots.iter().map(|b| b.key).collect(),
        s_in,
        r_in,
        s_out,
        r_out,
    };
    (p, w)
}

fn mul(a: u64, b: u64) -> u64 {
    use p3_field::{PrimeCharacteristicRing, PrimeField64};
    (tally_poc::Val::from_u64(a) * tally_poc::Val::from_u64(b)).as_canonical_u64()
}

type Traces = Vec<RowMajorMatrix<tally_poc::Val>>;
type CheckFn<'a> = Box<dyn Fn() -> Result<Vec<[u64; 25]>, Box<dyn std::error::Error>> + 'a>;
type TracesFn<'a> = Box<dyn Fn(&[[u64; 25]]) -> Traces + 'a>;
type ProveFn<'a> = Box<
    dyn Fn(
            &ProverData<Config>,
            &mut [RowMajorMatrix<tally_poc::Val>],
        ) -> Result<Vec<u8>, TallyError>
        + 'a,
>;
type VerifyFn<'a> = Box<dyn Fn(&[u8]) -> Result<f64, TallyError> + 'a>;

/// What `measure` needs of either relation's statement.
struct Chunk<'a> {
    tables: &'a [TallyTable],
    heights: &'a [usize],
    bits: tally_poc::security::Bits,
    /// Native check and permutation inputs.
    check: CheckFn<'a>,
    setup: Box<dyn Fn() -> Result<ProverData<Config>, TallyError> + 'a>,
    traces: TracesFn<'a>,
    prove: ProveFn<'a>,
    /// Verifies and returns the setup seconds.
    verify: VerifyFn<'a>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut a = args()?;
    let cap = if a.v2 {
        v2::chunk::FULL_CHUNK_ENTRIES
    } else {
        CHUNK_CAPACITY
    };
    if a.n == 0 {
        a.n = cap;
    }
    if a.n > cap {
        return Err(format!("--n must be in 1..={cap}, the chunk capacity").into());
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
    let mut rng = StdRng::seed_from_u64(a.n as u64 ^ (a.lanes as u64) << 32);
    if a.v2 {
        let (p, w) = middle_chunk_v2(&mut rng, a.n, a.lanes);
        let st = v2::chunk::Statement::new(&p, v2::chunk::CHUNK_BUDGET)?;
        let budget = v2::chunk::CHUNK_BUDGET;
        measure(
            &a,
            Chunk {
                tables: &st.tables,
                heights: &st.heights,
                bits: st.bits(),
                check: Box::new(|| {
                    v2::native::check_chunk(&p, &w)?;
                    Ok(v2::native::chunk_inputs(&p, &w))
                }),
                setup: Box::new(|| st.setup()),
                traces: Box::new(|i| st.traces(i)),
                prove: Box::new(|pd, t| encode_chunk(&st.prove(pd, t)?)),
                verify: Box::new(|bytes| {
                    let t0 = Instant::now();
                    let vst = v2::chunk::Statement::new(&p, budget)?;
                    let vd = vst.setup()?;
                    let s = t0.elapsed().as_secs_f64();
                    vst.verify(&vd.common, &decode_chunk(bytes)?)?;
                    Ok(s)
                }),
            },
        )
    } else {
        let (p, w) = middle_chunk(&mut rng, a.n, a.lanes);
        let st = Statement::new(&p, CHUNK_CAPACITY)?;
        measure(
            &a,
            Chunk {
                tables: &st.tables,
                heights: &st.heights,
                bits: tally_poc::security::bits(&st),
                check: Box::new(|| {
                    check_chunk(&p, &w)?;
                    Ok(chunk_inputs(&p, &w))
                }),
                setup: Box::new(|| st.setup()),
                traces: Box::new(|i| st.traces(i)),
                prove: Box::new(|pd, t| encode_chunk(&st.prove(pd, t)?)),
                verify: Box::new(|bytes| {
                    let t0 = Instant::now();
                    let vst = Statement::new(&p, CHUNK_CAPACITY)?;
                    let vd = vst.setup()?;
                    let s = t0.elapsed().as_secs_f64();
                    vst.verify(&vd.common, &decode_chunk(bytes)?)?;
                    Ok(s)
                }),
            },
        )
    }
}

fn measure(a: &Args, c: Chunk) -> Result<(), Box<dyn std::error::Error>> {
    let threads = p3_maybe_rayon::prelude::current_num_threads();
    let relation = if a.v2 { "v2" } else { "v1" };
    let widths: Vec<usize> = (c.tables.iter())
        .map(p3_air::BaseAir::<tally_poc::Val>::width)
        .collect();
    // Main LDE: ZK doubles each trace, then the blow-up; Goldilocks elements are 8 bytes.
    let lde_gb = (c.heights.iter().zip(&widths))
        .map(|(h, w)| (h * w * 8 * 2) << LOG_BLOWUP)
        .sum::<usize>() as f64
        / 1e9;
    let profile = if a.v2 {
        tally_poc::v2::chunk::TALLY_V2_PROFILE
    } else {
        TALLY_PROFILE
    };
    println!(
        "relation {relation}, profile {PROFILE} ({profile:?}), n {}, L {}, \
         threads {threads}, parallel {}",
        a.n,
        a.lanes,
        cfg!(feature = "parallel")
    );
    for (t, (h, w)) in c.tables.iter().zip(c.heights.iter().zip(&widths)) {
        let name = match t {
            TallyTable::Tally(_) => "T_tally",
            TallyTable::TallyV2(_) => "T_tally v2",
            TallyTable::Keccak(_) => "T_keccak",
        };
        println!("  {name}: {h} rows x {w} columns");
    }
    println!("  security: {}", c.bits);
    println!("  main LDE estimate: {lde_gb:.2} GB");
    if lde_gb > a.max_gb {
        return Err(format!("estimated {lde_gb:.1} GB over --max-gb {}", a.max_gb).into());
    }

    let (t0, c0) = (Instant::now(), cpu_s());
    let inputs = (c.check)()?;
    let t_check = t0.elapsed().as_secs_f64();
    let pd = (c.setup)()?;
    let t_setup = t0.elapsed().as_secs_f64() - t_check;
    let mut traces = (c.traces)(&inputs);
    let t_trace = t0.elapsed().as_secs_f64() - t_check - t_setup;
    let bytes = (c.prove)(&pd, &mut traces)?;
    let (prove_s, prove_cpu) = (t0.elapsed().as_secs_f64(), cpu_s() - c0);
    let t_stark = prove_s - t_check - t_setup - t_trace;
    drop((traces, pd));
    let prove_hwm = status_kb("VmHWM:");

    let (t1, c1) = (Instant::now(), cpu_s());
    let v_setup = (c.verify)(&bytes)?;
    let (verify_s, verify_cpu) = (t1.elapsed().as_secs_f64(), cpu_s() - c1);

    println!(
        "  prove {prove_s:.3} s wall, {prove_cpu:.2} s cpu (check {t_check:.3}, setup \
         {t_setup:.3}, traces {t_trace:.3}, stark {t_stark:.3}); {:.2} ms cpu per entry",
        1e3 * prove_cpu / a.n as f64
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
        "ROW|{relation}|{PROFILE}|{}|{}|{threads}|{prove_s:.3}|{prove_cpu:.2}|{verify_s:.3}|{v_setup:.3}|{}|{:.2}|{}|{}|{:.2}",
        a.n,
        a.lanes,
        bytes.len(),
        status_kb("VmHWM:") as f64 / 1e6,
        c.heights[0],
        c.heights[1],
        c.bits.conjectured,
    );
    Ok(())
}
