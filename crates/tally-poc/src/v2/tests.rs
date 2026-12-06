//! Relation v2: honest proofs, the protocol API, reconstruction across wardens, ZK, and a
//! negative test per cheat; each `kill_*` test turns off the group that rejects a cheat and
//! shows the cheat then verifies. Run in release: debug builds check constraints in the prover.

use std::panic::{AssertUnwindSafe, catch_unwind};

use circuit::blind::{BLIND_RING, unmasked_terminal_with};
use circuit::stark::StarkError;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};

use super::air::*;
use super::chunk::*;
use super::native::*;
use crate::Val;
use crate::chunk::{MAX_CHUNK_PROOF_BYTES, TALLY_PROFILE, TallyError, encode_chunk};
use crate::groups::with_disabled;
use crate::native::{BallotPublic, ChunkEnd, MAX_LANES, P, add, commit, make_ballot, open, share};

const WARDEN: u8 = 4;
const EID: [u8; 32] = [0xE1; 32];
const FREEZE: [u8; 32] = [0xF1; 32];
/// The chunk budget of the chunk-level tests.
const CAP: usize = 6;
/// The fixtures' committee size: dealers and wardens are `1..=NU`.
const NU: usize = 16;

/// Warden `warden`'s view of a tally: the log with masked flags, `X`, the zero entries, every
/// key, `Kf` and the true sum.
#[derive(Clone)]
struct Fixture {
    warden: u8,
    lanes: usize,
    cap: usize,
    log: Vec<LogEntry>,
    all_keys: Vec<[u8; 32]>,
    excluded: Vec<u32>,
    zeros: Vec<ZeroEntry>,
    zero_keys: Vec<[u8; 32]>,
    nu: usize,
    theta: usize,
    kf: [u8; 32],
    hf: [u8; 32],
    keys: Vec<[u8; 32]>,
    sum: Vec<u64>,
}

impl Fixture {
    /// `n` log entries with random shares below `2^20` and flag shares 0, 1 or any element
    /// (by position mod 3), positions `excluded` excluded, `z` zero entries.
    fn new(seed: u64, warden: u8, lanes: usize, n: u32, excluded: &[u32], z: usize) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let kf: [u8; 32] = rng.random();
        let mut log = Vec::new();
        let mut all_keys = Vec::new();
        for k in 0..n {
            let (key, ctx): ([u8; 32], [u8; 32]) = (rng.random(), rng.random());
            let shares: Vec<u64> = (0..lanes).map(|_| rng.next_u64() >> 44).collect();
            let f = match k % 3 {
                0 => 0,
                1 => 1,
                _ => rng.next_u64() % P,
            };
            log.push(LogEntry {
                ballot: make_ballot(warden, key, ctx, &shares).public,
                flag: masked_flag(warden, &kf, k, f),
            });
            all_keys.push(key);
        }
        let mut zeros = Vec::new();
        let mut zero_keys = Vec::new();
        for d in 1..=z as u8 {
            let (key, nonce): ([u8; 32], [u8; 32]) = (rng.random(), rng.random());
            let shares: Vec<u64> = (0..lanes).map(|_| rng.next_u64() % P).collect();
            zeros.push(zero_entry(warden, d, nonce, key, &shares));
            zero_keys.push(key);
        }
        let mut fx = Self {
            warden,
            lanes,
            cap: CAP,
            log,
            all_keys,
            excluded: excluded.to_vec(),
            zeros,
            zero_keys,
            nu: NU,
            theta: 1,
            kf,
            hf: flag_tag(warden, &kf),
            keys: vec![],
            sum: vec![],
        };
        fx.recount();
        fx
    }

    /// Keys of the counted entries and the true sum, after a change of `X` or the zeros.
    fn recount(&mut self) {
        self.keys = (0u32..)
            .zip(&self.all_keys)
            .filter(|(k, _)| !self.excluded.contains(k))
            .map(|(_, key)| *key)
            .collect();
        self.sum = tally_sum(self.lanes, &self.public(), &self.secrets()).unwrap();
    }

    fn with_cap(mut self, cap: usize) -> Self {
        self.cap = cap;
        self
    }

    fn public(&self) -> TallyPublic<'_> {
        TallyPublic {
            warden: self.warden,
            freeze: FREEZE,
            hf: self.hf,
            log: &self.log,
            excluded: &self.excluded,
            zeros: &self.zeros,
            sum: &self.sum,
        }
    }

    fn secrets(&self) -> TallySecrets<'_> {
        TallySecrets {
            kf: &self.kf,
            keys: &self.keys,
            zero_keys: &self.zero_keys,
        }
    }

    fn params(&self) -> TallyParams {
        TallyParams::with_capacity(EID, self.lanes, self.nu, self.theta, self.cap)
    }

    fn m(&self) -> usize {
        self.public()
            .chunk_items(self.lanes, self.cap)
            .unwrap()
            .len()
    }

    fn salts(&self) -> Vec<[u8; 32]> {
        (0..self.m() - 1).map(|k| [k as u8 + 0x60; 32]).collect()
    }

    fn chunks(&self) -> Vec<(ChunkPublic, ChunkWitness)> {
        let (p, s) = (self.public(), self.secrets());
        plan(&EID, self.lanes, &p, &s, self.cap, &self.salts()).unwrap()
    }

    fn prove(&self) -> Vec<u8> {
        TallyProver::new(self.params())
            .prove_with_salts(&self.public(), &self.secrets(), &self.salts())
            .unwrap()
    }

    fn verify(&self, proof: &[u8]) -> Result<(), TallyError> {
        TallyVerifier::new(self.params()).verify(&self.public(), proof)
    }

    fn blob(&self, proof: &[u8]) -> Vec<crate::chunk::BlobChunk> {
        crate::chunk::decode_blob_as(TALLY_PROOF_VERSION, proof, self.m()).unwrap()
    }
}

/// Dealer `d`'s zero entry as warden `warden` tallies it: `ctx` is the dealer's, `shares` its
/// warden's shares under `key`.
fn zero_entry(warden: u8, d: u8, nonce: [u8; 32], key: [u8; 32], shares: &[u64]) -> ZeroEntry {
    let ctx = wardens_crypto::ballot_ctx(&EID, &dealer_handle(&EID, d), &nonce);
    ZeroEntry {
        dealer: Some((d, nonce)),
        ballot: make_ballot(warden, key, ctx, shares).public,
    }
}

/// Twelve log entries, entry 5 excluded, two zero entries, budget 6: chunks `[0..5)`, `{6..9}`
/// (pad blocks 0 and 1), `{10, 11}`, then the zero chunk.
fn base(seed: u64) -> Fixture {
    Fixture::new(seed, WARDEN, 2, 12, &[5], 2)
}

/// Chunk 1: both ends committed, two pad rows.
fn middle(seed: u64) -> (ChunkPublic, ChunkWitness) {
    let (p, w) = base(seed).chunks().swap_remove(1);
    assert_eq!(
        p.rows().iter().filter(|r| matches!(r, Row::Pad(_))).count(),
        2
    );
    (p, w)
}

/// `middle` with 0/1 flags, so its subtotals are small enough to also encode as `S + p`.
fn middle_small(seed: u64) -> (ChunkPublic, ChunkWitness) {
    let mut fx = base(seed);
    for (k, e) in (0u32..).zip(fx.log.iter_mut()) {
        e.flag = masked_flag(fx.warden, &fx.kf, k, u64::from(k % 2));
    }
    fx.recount();
    let (p, w) = fx.chunks().swap_remove(1);
    assert!(w.s_in[0] < u64::MAX - P && w.s_out[0] < u64::MAX - P);
    (p, w)
}

/// The zero chunk: `C_3` in, the revealed sum out.
fn last(seed: u64) -> (ChunkPublic, ChunkWitness) {
    let mut c = base(seed).chunks();
    let (p, w) = c.pop().unwrap();
    assert!(p.is_final() && p.items.iter().all(|i| matches!(i, Item::Zero(_))));
    (p, w)
}

fn verify(p: &ChunkPublic, bytes: &[u8]) -> Result<(), TallyError> {
    verify_chunk(p, bytes, CAP)
}

fn prove(p: &ChunkPublic, w: &ChunkWitness) -> Vec<u8> {
    prove_chunk(p, w, CAP).unwrap()
}

/// Proves `traces` against `prover`'s statement, no native checks; verifies against `verifier`.
fn run_traces(
    prover: &ChunkPublic,
    mut traces: Vec<RowMajorMatrix<Val>>,
    verifier: &ChunkPublic,
) -> Result<(), TallyError> {
    let st = Statement::new(prover, CAP)?;
    let pd = st.setup()?;
    let bytes = encode_chunk(&st.prove(&pd, &mut traces)?)?;
    verify(verifier, &bytes)
}

fn run(p: &ChunkPublic, inputs: &[[u64; 25]]) -> Result<(), TallyError> {
    run_traces(p, Statement::new(p, CAP)?.traces(inputs), p)
}

/// Release: the verifier rejects with `want` in its error. Debug: the prover may panic first.
fn assert_rejected(f: impl FnOnce() -> Result<(), TallyError>, want: &str) {
    match catch_unwind(AssertUnwindSafe(f)) {
        Err(_) if cfg!(debug_assertions) => {}
        Err(_) => panic!("prover panicked in a release build"),
        Ok(Err(TallyError::Stark(StarkError::Verify(e)))) => {
            assert!(e.contains(want), "rejected for {e}")
        }
        Ok(other) => panic!("cheat not rejected: {other:?}"),
    }
}

const OOD: &str = "OodEvaluationMismatch";

fn row_of(p: &ChunkPublic, row: Row) -> usize {
    p.rows().iter().position(|&x| x == row).unwrap()
}

/// Index of row `row`'s permutation in the chunk's inputs.
fn perm_of(p: &ChunkPublic, row: Row) -> usize {
    let rows = p.rows();
    rows[..row_of(p, row)].iter().filter(|x| x.hashes()).count()
}

/// `s_in` plus the weighted shares under the witness keys, whatever the public `h`.
fn sum_with(p: &ChunkPublic, w: &ChunkWitness) -> Vec<u64> {
    let mut s = w.s_in.clone();
    for (it, k) in p.items.iter().zip(&w.keys) {
        let b = it.ballot();
        let (_, masks) = open(p.warden, k, &b.ctx, p.lanes);
        let f = Val::from_u64(weight(p.warden, &w.kf, it));
        let d: Vec<u64> = (b.e.iter().zip(&masks))
            .map(|(&e, &m)| (f * Val::from_u64(share(e, m))).as_canonical_u64())
            .collect();
        s = add(&s, &d);
    }
    s
}

/// Claims `s_out` at the end: a new `C_{k+1}` or the revealed sum.
fn set_end(p: &mut ChunkPublic, w: &mut ChunkWitness, s_out: Vec<u64>) {
    p.end = match p.end {
        ChunkEnd::Commit(_) => ChunkEnd::Commit(commit(p.warden, &p.t, p.k + 1, &s_out, &w.r_out)),
        ChunkEnd::Reveal(_) => ChunkEnd::Reveal(s_out.clone()),
    };
    w.s_out = s_out;
}

fn reclaim(p: &mut ChunkPublic, w: &mut ChunkWitness) {
    let s = sum_with(p, w);
    set_end(p, w, s);
}

type InputsEdit<'a> = &'a dyn Fn(&mut ChunkPublic, &mut [[u64; 25]]);
type TraceEdit<'a> = &'a dyn Fn(&TallyAir, &mut RowMajorMatrix<Val>);

const NO_INPUTS: InputsEdit<'static> = &|_, _| {};
const NO_TRACE: TraceEdit<'static> = &|_, _| {};

/// Edits the honest permutation inputs and the T_tally trace, then claims the end the edited
/// trace's `acc` reaches (edits must not touch the boundary-out row).
fn cheat(
    p: &ChunkPublic,
    w: &ChunkWitness,
    inputs: InputsEdit,
    trace: TraceEdit,
) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (mut q, mut w) = (p.clone(), w.clone());
    loop {
        let mut inp = chunk_inputs(&q, &w);
        inputs(&mut q, &mut inp);
        let st = Statement::new(&q, CAP).unwrap();
        let mut traces = st.traces(&inp);
        trace(st.tally(), &mut traces[0]);
        let (l, width, end) = (st.tally().layout(), traces[0].width, q.rows().len() - 1);
        let s_out: Vec<u64> = (0..q.lanes)
            .map(|x| traces[0].values[end * width + l.acc + x].as_canonical_u64())
            .collect();
        if s_out == w.s_out {
            return (q, traces);
        }
        set_end(&mut q, &mut w, s_out);
    }
}

fn cell(t: &mut RowMajorMatrix<Val>, r: usize, c: usize) -> &mut Val {
    let w = t.width;
    &mut t.values[r * w + c]
}

/// Recomputes `f` on log rows from the trace's own pads (what `TAL-FLAG` reads), then `acc`.
fn refill(air: &TallyAir, t: &mut RowMajorMatrix<Val>) {
    let (l, q) = (air.layout(), air.pre_layout());
    let pre = air.preprocessed::<Val>();
    let width = t.width;
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        let pr = &pre.values[r * q.width..(r + 1) * q.width];
        if pr[q.lrow] == Val::ONE {
            let pad: Val = (0..8).map(|c| pr[q.csel + c] * row[l.pads + c]).sum();
            row[l.f] = pr[q.flag] - pad;
        }
    }
    fill_acc(air, t);
}

fn stark_err(r: Result<(), TallyError>) -> bool {
    matches!(r, Err(TallyError::Stark(_)))
}

fn chain_err(r: Result<(), TallyError>) -> bool {
    matches!(r, Err(TallyError::Chain(_)))
}

// --- honest proofs, the protocol API and reconstruction ---

/// Each chunk kind verifies alone: first, middle (two pad blocks) and the zero chunk.
#[test]
fn honest_chunks_verify() {
    for lanes in [1usize, 2, 6] {
        let fx = Fixture::new(lanes as u64, WARDEN, lanes, 12, &[5], 2);
        for (k, (p, w)) in fx.chunks().iter().enumerate() {
            verify(p, &prove(p, w)).unwrap_or_else(|e| panic!("L {lanes} chunk {k}: {e}"));
        }
    }
}

/// Whole tallies through the public prover (OS salts) and verifier, including an empty count
/// (every entry excluded) and a single log chunk.
#[test]
fn honest_tallies_verify_their_sum_only() {
    let cases = [
        base(70),
        Fixture::new(71, WARDEN, 1, 3, &[0, 1, 2], 1),
        Fixture::new(72, WARDEN, 6, 4, &[], 3).with_cap(16),
        Fixture::new(73, 16, 2, 30, &[0, 9, 17, 29], 2).with_cap(10),
    ];
    for fx in cases {
        let proof = TallyProver::new(fx.params())
            .prove(&fx.public(), &fx.secrets())
            .unwrap();
        assert_eq!(proof[0], TALLY_PROOF_VERSION);
        assert_eq!(fx.blob(&proof).len(), fx.m());
        fx.verify(&proof).unwrap();
        let mut other = fx.clone();
        other.sum[0] = (other.sum[0] + 1) % P;
        assert!(stark_err(other.verify(&proof)), "sum + 1");
        let mut other = fx.clone();
        other.hf[0] ^= 1;
        assert!(stark_err(other.verify(&proof)), "hf");
        let v = TallyVerifier::new(fx.params());
        let freeze = TallyPublic {
            freeze: [0; 32],
            ..fx.public()
        };
        assert!(stark_err(v.verify(&freeze, &proof)), "freeze digest");
        // Another eid: the zero entries' ctx are no longer their dealers'.
        let eid = TallyVerifier::new(TallyParams::with_capacity([2; 32], fx.lanes, NU, 1, fx.cap));
        assert!(eid.verify(&fx.public(), &proof).is_err(), "eid");
        let warden = TallyPublic {
            warden: fx.warden + 1,
            ..fx.public()
        };
        assert!(v.verify(&warden, &proof).is_err(), "warden");
    }
}

/// `Σ_t λ_t·S_t` at 0 over wardens `xs`.
fn interpolate(xs: &[u8], sums: &[Vec<u64>], lane: usize) -> u64 {
    let mut acc = Val::ZERO;
    for &xj in xs {
        let mut l = Val::ONE;
        for &xm in xs.iter().filter(|&&x| x != xj) {
            let (xm, xj) = (Val::from_u8(xm), Val::from_u8(xj));
            l *= xm * (xm - xj).inverse();
        }
        acc += l * Val::from_u64(sums[usize::from(xj) - 1][lane]);
    }
    acc.as_canonical_u64()
}

/// A polynomial of degree `deg` with constant `c`, evaluated at `x`.
fn poly(coeffs: &[u64], x: u8) -> u64 {
    let x = Val::from_u8(x);
    (coeffs.iter().rev())
        .fold(Val::ZERO, |a, &c| a * x + Val::from_u64(c))
        .as_canonical_u64()
}

/// θ = 2, 3 with ν = 3θ − 2: ballots shared at degree < θ, flags `b_k` ∈ {0, 1} shared at
/// degree < θ, θ zero packages at degree 2(θ − 1). Any 2θ − 1 warden sums interpolate to the
/// selected tally, excluded entries skipped; some wardens prove and verify their sums.
#[test]
fn sums_reconstruct_the_selected_tally() {
    for theta in [2u8, 3] {
        let nu = 3 * theta - 2;
        let lanes = 2;
        let mut rng = StdRng::seed_from_u64(u64::from(theta));
        let n = 11u32;
        let excluded = [2u32, 7];
        let votes: Vec<Vec<u64>> = (0..n)
            .map(|_| (0..lanes).map(|_| rng.random_range(0..1000u64)).collect())
            .collect();
        let b: Vec<u64> = (0..n).map(|k| u64::from(k % 3 != 1)).collect();
        let rand_poly = |rng: &mut StdRng, c: u64, deg: usize| -> Vec<u64> {
            core::iter::once(c)
                .chain((0..deg).map(|_| rng.next_u64() % P))
                .collect()
        };
        let d = usize::from(theta) - 1;
        let vote_polys: Vec<Vec<Vec<u64>>> = (votes.iter())
            .map(|v| v.iter().map(|&x| rand_poly(&mut rng, x, d)).collect())
            .collect();
        let flag_polys: Vec<Vec<u64>> = b.iter().map(|&x| rand_poly(&mut rng, x, d)).collect();
        let zero_polys: Vec<Vec<Vec<u64>>> = (0..theta)
            .map(|_| (0..lanes).map(|_| rand_poly(&mut rng, 0, 2 * d)).collect())
            .collect();
        let ctxs: Vec<[u8; 32]> = (0..n).map(|_| rng.random()).collect();
        let nonces: Vec<[u8; 32]> = (0..theta).map(|_| rng.random()).collect();

        let mut fixtures = Vec::new();
        for i in 1..=nu {
            let kf: [u8; 32] = rng.random();
            let mut log = Vec::new();
            let mut all_keys = Vec::new();
            for k in 0..n as usize {
                let key: [u8; 32] = rng.random();
                let s: Vec<u64> = vote_polys[k].iter().map(|c| poly(c, i)).collect();
                let f = poly(&flag_polys[k], i);
                log.push(LogEntry {
                    ballot: make_ballot(i, key, ctxs[k], &s).public,
                    flag: masked_flag(i, &kf, k as u32, f),
                });
                all_keys.push(key);
            }
            let mut zeros = Vec::new();
            let mut zero_keys = Vec::new();
            for (d, (zp, nonce)) in (1u8..).zip(zero_polys.iter().zip(&nonces)) {
                let key: [u8; 32] = rng.random();
                let z: Vec<u64> = zp.iter().map(|c| poly(c, i)).collect();
                zeros.push(zero_entry(i, d, *nonce, key, &z));
                zero_keys.push(key);
            }
            let mut fx = Fixture {
                warden: i,
                lanes,
                cap: 8,
                log,
                all_keys,
                excluded: excluded.to_vec(),
                zeros,
                zero_keys,
                nu: usize::from(nu),
                theta: usize::from(theta),
                kf,
                hf: flag_tag(i, &kf),
                keys: vec![],
                sum: vec![],
            };
            fx.recount();
            fixtures.push(fx);
        }
        let sums: Vec<Vec<u64>> = fixtures.iter().map(|f| f.sum.clone()).collect();
        let want: Vec<u64> = (0..lanes)
            .map(|l| {
                (0..n as usize)
                    .filter(|k| !excluded.contains(&(*k as u32)))
                    .map(|k| b[k] * votes[k][l])
                    .sum()
            })
            .collect();
        let need = 2 * usize::from(theta) - 1;
        let all: Vec<u8> = (1..=nu).collect();
        for xs in [&all[..need], &all[usize::from(nu) - need..], &all[..]] {
            let got: Vec<u64> = (0..lanes).map(|l| interpolate(xs, &sums, l)).collect();
            assert_eq!(got, want, "theta {theta}, wardens {xs:?}");
        }
        // 2θ − 2 sums do not determine it: the degree is 2(θ − 1).
        let short: Vec<u64> = (0..lanes)
            .map(|l| interpolate(&all[..need - 1], &sums, l))
            .collect();
        assert_ne!(short, want, "theta {theta}: too few sums");
        for fx in fixtures.iter().step_by(usize::from(theta)) {
            let proof = TallyProver::new(fx.params())
                .prove(&fx.public(), &fx.secrets())
                .unwrap();
            fx.verify(&proof)
                .unwrap_or_else(|e| panic!("theta {theta} warden {}: {e}", fx.warden));
        }
    }
}

#[test]
fn wire_is_strict() {
    let fx = base(3);
    let proof = fx.prove();
    let want = if cfg!(feature = "fri-p8") { 0x5D } else { 0x5E };
    assert_eq!(proof[0], want);
    let mut other = proof.clone();
    // v1, the retired v2 profile, a ballot and a selection proof.
    for v in [
        crate::chunk::TALLY_PROOF_VERSION,
        0x5B,
        0x5C,
        circuit::wire::PROOF_VERSION,
        0x85,
        0x86,
    ] {
        other[0] = v;
        assert!(matches!(fx.verify(&other), Err(TallyError::Wire(_))));
    }
    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(matches!(fx.verify(&trailing), Err(TallyError::Wire(_))));
    let over = vec![TALLY_PROOF_VERSION; fx.m() * (MAX_CHUNK_PROOF_BYTES + 64) + 17];
    assert!(matches!(
        fx.verify(&over),
        Err(TallyError::Wire("over the size cap"))
    ));
    // A v1 proof of the same keys never verifies as v2.
    assert_ne!(crate::chunk::TALLY_PROOF_VERSION, TALLY_PROOF_VERSION);
}

/// `bytes` with the one-byte varint at `at` spelled in two bytes: postcard decodes it as before.
fn overlong(bytes: &[u8], at: usize) -> Vec<u8> {
    assert!(bytes[at] < 0x80, "a one-byte varint");
    let mut out = bytes[..at].to_vec();
    out.extend([bytes[at] | 0x80, 0x00]);
    out.extend_from_slice(&bytes[at + 1..]);
    out
}

/// One accepted byte string per proof: an overlong varint in the blob (its chunk count) or inside
/// a chunk proof (its last `degree_bits`, ahead of the two PoW witnesses) is refused.
#[test]
fn wire_is_canonical() {
    let fx = base(5);
    let proof = fx.prove();
    let long = overlong(&proof, 1);
    assert_eq!(
        postcard::from_bytes::<Vec<crate::chunk::BlobChunk>>(&long[1..])
            .unwrap()
            .len(),
        fx.m()
    );
    assert!(matches!(
        fx.verify(&long),
        Err(TallyError::Wire("non-canonical encoding"))
    ));
    let mut blob = fx.blob(&proof);
    let inner = &blob[1].1;
    let at = inner.len() - 18;
    let last = crate::chunk::decode_chunk(inner)
        .unwrap()
        .degree_bits
        .last()
        .copied();
    assert_eq!(Some(usize::from(inner[at])), last);
    blob[1].1 = overlong(inner, at);
    assert!(matches!(
        fx.verify(&encode_blob(&blob).unwrap()),
        Err(TallyError::Wire("non-canonical encoding"))
    ));
}

/// Truncations and byte flips of a valid proof are refused, and never by a panic.
#[test]
fn mutated_proofs_never_panic() {
    let fx = Fixture::new(4, WARDEN, 2, 4, &[1], 1).with_cap(8);
    let proof = fx.prove();
    fx.verify(&proof).unwrap();
    let refused = |bytes: &[u8], what: &str| match fx.verify(bytes) {
        Ok(()) => panic!("{what}: accepted"),
        Err(TallyError::Panic) => panic!("{what}: panicked"),
        Err(_) => {}
    };
    let n = proof.len();
    for cut in [0, 1, 2, 40, n / 2, n - 8, n - 1] {
        refused(&proof[..cut], &format!("cut at {cut}"));
    }
    let mut rng = StdRng::seed_from_u64(0x5eed);
    for i in 0..100 {
        let mut bytes = proof.clone();
        let pos = rng.random_range(0..n);
        bytes[pos] ^= rng.random_range(1..=255u8);
        refused(&bytes, &format!("flip {i} at {pos}"));
    }
}

#[test]
fn inputs_are_checked() {
    let fx = base(47);
    let proof = fx.prove();
    let v = TallyVerifier::new(fx.params());
    let rel = |r: Result<(), TallyError>, want: RelationError| {
        assert!(
            matches!(r, Err(TallyError::RelationV2(e)) if e == want),
            "{r:?}, want {want:?}"
        );
    };
    let p = fx.public();
    rel(
        v.verify(&TallyPublic { warden: 0, ..p }, &proof),
        RelationError::Shape,
    );
    rel(
        v.verify(&TallyPublic { zeros: &[], ..p }, &proof),
        RelationError::Dealers,
    );
    for x in [&[5u32, 3][..], &[5, 5], &[12]] {
        rel(
            v.verify(&TallyPublic { excluded: x, ..p }, &proof),
            RelationError::Excluded,
        );
    }
    let mut sum_p = fx.sum.clone();
    sum_p[0] = P;
    rel(
        v.verify(&TallyPublic { sum: &sum_p, ..p }, &proof),
        RelationError::Encoding,
    );
    let mut log = fx.log.clone();
    log[3].flag = P;
    rel(
        v.verify(&TallyPublic { log: &log, ..p }, &proof),
        RelationError::Encoding,
    );
    // A non-canonical value in an excluded entry is not read.
    log = fx.log.clone();
    log[5].flag = P;
    log[5].ballot.e[0] = P;
    v.verify(&TallyPublic { log: &log, ..p }, &proof).unwrap();
    let mut zeros = fx.zeros.clone();
    zeros[1].ballot.e[1] = P;
    rel(
        v.verify(&TallyPublic { zeros: &zeros, ..p }, &proof),
        RelationError::Encoding,
    );
    let many: Vec<ZeroEntry> = (1..=CAP as u8 + 1)
        .map(|d| zero_entry(WARDEN, d, [d; 32], [d; 32], &[1, 2]))
        .collect();
    rel(
        v.verify(&TallyPublic { zeros: &many, ..p }, &proof),
        RelationError::Shape,
    );
    let lanes7 = TallyVerifier::new(TallyParams::with_capacity(EID, 7, NU, 1, CAP));
    rel(lanes7.verify(&p, &proof), RelationError::Shape);
    // The prover refuses a wrong Kf, a missing key or a false sum before any STARK work.
    let pv = TallyProver::new(fx.params());
    let other = [0x77u8; 32];
    let s = fx.secrets();
    let r = pv.prove(&p, &TallySecrets { kf: &other, ..s });
    assert!(matches!(r, Err(TallyError::RelationV2(RelationError::Hf))));
    let r = pv.prove(
        &p,
        &TallySecrets {
            keys: &fx.keys[1..],
            ..s
        },
    );
    assert!(matches!(
        r,
        Err(TallyError::RelationV2(RelationError::Shape))
    ));
    let mut wrong = fx.keys.clone();
    wrong[2][0] ^= 1;
    let r = pv.prove(&p, &TallySecrets { keys: &wrong, ..s });
    assert!(matches!(
        r,
        Err(TallyError::RelationV2(RelationError::H(_)))
    ));
    let mut other_sum = fx.sum.clone();
    other_sum[1] = (other_sum[1] + 1) % P;
    let r = pv.prove(
        &TallyPublic {
            sum: &other_sum,
            ..p
        },
        &s,
    );
    assert!(matches!(
        r,
        Err(TallyError::RelationV2(RelationError::Reveal))
    ));
}

/// A tally needs `θ` zero entries of distinct dealers in `1..=ν`, each with its dealer's `ctx`:
/// `θ − 1`, a dealer twice, another nonce, dealer 0 or `ν + 1` are refused by both sides.
#[test]
fn zero_dealers_are_checked() {
    let fx = Fixture::new(48, WARDEN, 2, 5, &[1], 3).with_cap(8);
    let theta = |t: usize| Fixture {
        theta: t,
        ..fx.clone()
    };
    let proof = theta(3).prove();
    theta(3).verify(&proof).unwrap();
    Fixture { nu: 3, ..theta(3) }.verify(&proof).unwrap();
    let dealers = |r: Result<(), TallyError>| {
        matches!(r, Err(TallyError::RelationV2(RelationError::Dealers)))
    };
    let prover = |f: &Fixture| {
        TallyProver::new(f.params())
            .prove(&f.public(), &f.secrets())
            .map(drop)
    };
    let mut cases = vec![("theta - 1 dealers", theta(4))];
    let mut twice = theta(3);
    twice.zeros[2] = zero_entry(WARDEN, 1, [9; 32], [9; 32], &[1, 2]);
    cases.push(("a dealer twice", twice));
    let mut nonce = theta(3);
    if let Some((_, n)) = nonce.zeros[1].dealer.as_mut() {
        n[0] ^= 1;
    }
    cases.push(("another nonce", nonce));
    let mut zero = theta(1);
    zero.zeros[0] = zero_entry(WARDEN, 0, [9; 32], [9; 32], &[1, 2]);
    cases.push(("dealer 0", zero));
    // Dealers 1, 2, 3 with `ν = 2`; `ν = 3` accepts them.
    let over = Fixture { nu: 2, ..theta(3) };
    cases.push(("a dealer above nu", over));
    let mut over = theta(1);
    over.zeros[0] = zero_entry(WARDEN, 17, [9; 32], [9; 32], &[1, 2]);
    cases.push(("dealer nu + 1", over));
    for (what, f) in cases {
        assert!(dealers(f.verify(&proof)), "{what}: verifier");
        assert!(dealers(prover(&f)), "{what}: prover");
    }
}

/// Zero entries without a dealer (the wardens adapter's): the proof does not bind the dealer, so
/// the same proof verifies, and `θ − 1` entries, more than `ν` or one `ctx` twice are refused.
#[test]
fn caller_bound_zero_entries_are_checked() {
    let mut fx = Fixture::new(49, WARDEN, 2, 5, &[1], 3).with_cap(8);
    fx.theta = 3;
    let proof = fx.prove();
    for z in &mut fx.zeros {
        z.dealer = None;
    }
    fx.verify(&proof).unwrap();
    let prover = |f: &Fixture| {
        TallyProver::new(f.params())
            .prove(&f.public(), &f.secrets())
            .map(drop)
    };
    prover(&fx).unwrap();
    let dealers = |r: Result<(), TallyError>| {
        matches!(r, Err(TallyError::RelationV2(RelationError::Dealers)))
    };
    let mut twice = fx.clone();
    twice.zeros[2].ballot.ctx = twice.zeros[0].ballot.ctx;
    let cases = [
        (
            "theta - 1 entries",
            Fixture {
                theta: 4,
                ..fx.clone()
            },
        ),
        (
            "more than nu",
            Fixture {
                nu: 2,
                ..fx.clone()
            },
        ),
        ("a ctx twice", twice),
    ];
    for (what, f) in cases {
        assert!(dealers(f.verify(&proof)), "{what}: verifier");
        assert!(dealers(prover(&f)), "{what}: prover");
    }
}

#[test]
fn two_proofs_of_one_chunk_differ() {
    let (p, w) = middle(6);
    let (a, b) = (prove(&p, &w), prove(&p, &w));
    assert_ne!(a, b);
    verify(&p, &a).unwrap();
    verify(&p, &b).unwrap();
}

/// Each table's published LogUp terminal differs from the one its own tuples give, which an
/// observer could recompute from a guessed witness; with the ring off they are equal.
#[test]
fn terminals_are_masked() {
    let (p, w) = middle(7);
    let proved = || {
        let st = Statement::new(&p, CAP).unwrap();
        let pd = st.setup().unwrap();
        let mut traces = st.traces(&chunk_inputs(&p, &w));
        let proof = st.prove(&pd, &mut traces).unwrap();
        (0..2)
            .map(|i| {
                let published = proof.lookup_terminals[i].as_ref().map(|t| t.0);
                let (tables, cfg) = (&st.tables, public_config());
                let own =
                    unmasked_terminal_with(&cfg, tables, i, &traces, &st.pvs, &proof, &pd.common);
                assert!(own.is_some() && published.is_some(), "table {i}");
                (published, own)
            })
            .collect::<Vec<_>>()
    };
    for (i, (published, own)) in proved().into_iter().enumerate() {
        assert_ne!(published, own, "table {i} is not masked");
    }
    for (i, (published, own)) in with_disabled(&[BLIND_RING], proved).into_iter().enumerate() {
        assert_eq!(published, own, "table {i} without the ring");
    }
}

/// Every full chunk shape (dense, sparse, first, zero) for every lane count fills `2^14` T_keccak
/// rows and keeps `100 + log2(MAX_CHUNKS)` bits with its terms summed, which v1's profile does
/// not; one entry more does not fit the budget.
#[test]
fn full_chunks_keep_100_bits() {
    let need = 100.0 + (MAX_CHUNKS as f64).log2();
    let (mut lowest, mut proven) = (f64::INFINITY, f64::INFINITY);
    for lanes in 1..=MAX_LANES {
        for (what, st) in crate::security::v2_full_chunks(lanes) {
            assert_eq!(
                st.heights,
                [1024, 1 << crate::chunk::CHUNK_LOG_HEIGHT],
                "L {lanes} {what}"
            );
            let bits = st.chunk_bits();
            assert!(bits >= need, "L {lanes} {what}: {bits:.2}");
            assert!(st.bits().conjectured >= 100.0);
            let v1 = crate::security::chunk_bits(&st.tables, &st.heights, &TALLY_PROFILE);
            assert!(v1 < need, "L {lanes} {what}: {v1:.2} under v1's profile");
            lowest = lowest.min(bits);
            proven = proven.min(st.bits().proven);
        }
    }
    let st = crate::security::v2_full_chunks(2).swap_remove(0).1;
    // The proven list-decoding bound of a whole tally, every chunk at the lowest.
    let whole = circuit::security::union_bits([
        circuit::security::times(MAX_CHUNKS, proven),
        crate::security::BINDING_BITS,
    ]);
    eprintln!(
        "{} v2 chunks, every term summed: at least {lowest:.2} (need {need:.2}); {}; proven at \
         least {proven:.2} a chunk, {whole:.2} for {MAX_CHUNKS} chunks",
        circuit::config::PROFILE,
        st.bits()
    );
    let b = BallotPublic {
        ctx: [1; 32],
        e: vec![5, 6],
        h: [2; 32],
    };
    let over = ChunkPublic {
        warden: 1,
        lanes: 2,
        t: [3; 32],
        hf: [4; 32],
        k: 1,
        chunks: 3,
        items: (0..=FULL_CHUNK_ENTRIES as u32)
            .map(|pos| Item::Log {
                pos,
                ballot: b.clone(),
                flag: 7,
            })
            .collect(),
        c_in: Some([5; 32]),
        end: ChunkEnd::Commit([6; 32]),
    };
    assert!(matches!(
        Statement::new(&over, CHUNK_BUDGET),
        Err(TallyError::RelationV2(RelationError::Shape))
    ));
}

/// A tally of `MAX_CHUNKS` chunks keeps 100 bits for every lane count; a million consecutive
/// entries take 1,660 log chunks (at most 603 entries each) and the zero chunk.
#[test]
fn composed_bound_at_the_cap() {
    let million: Vec<u32> = (0..1_000_000).collect();
    let r = log_ranges(&million, CHUNK_BUDGET);
    assert_eq!(r.len(), 1660);
    assert!(r.iter().all(|x| x.len() <= FULL_CHUNK_ENTRIES));
    let mut lowest = f64::INFINITY;
    for lanes in 1..=MAX_LANES {
        let b = crate::security::composed_security_bits(lanes, MAX_CHUNKS);
        assert!(b >= 100.0, "L {lanes}: {b:.2}");
        lowest = lowest.min(b);
    }
    eprintln!(
        "{} v2 tally of {MAX_CHUNKS} chunks: at least {lowest:.2} bits",
        circuit::config::PROFILE
    );
}

/// The verifier derives `MAX_CHUNKS` chunks at most and refuses a tally needing more.
#[test]
fn chunk_count_is_capped() {
    let b = BallotPublic {
        ctx: [1; 32],
        e: vec![0, 0],
        h: [2; 32],
    };
    let entry = LogEntry { ballot: b, flag: 0 };
    let zeros = [zero_entry(WARDEN, 1, [1; 32], [1; 32], &[0, 0])];
    let v = TallyVerifier::new(TallyParams::with_capacity(EID, 2, NU, 1, 2));
    // At budget 2 each log chunk holds one entry and its pad block.
    for (n, refused) in [(MAX_CHUNKS - 1, false), (MAX_CHUNKS, true)] {
        let log = vec![entry.clone(); n];
        let p = TallyPublic {
            warden: WARDEN,
            freeze: FREEZE,
            hf: [0; 32],
            log: &log,
            excluded: &[],
            zeros: &zeros,
            sum: &[0, 0],
        };
        let r = v.verify(&p, &[]);
        let shape = matches!(r, Err(TallyError::RelationV2(RelationError::Shape)));
        assert_eq!(shape, refused, "{n} entries: {r:?}");
    }
}

// --- the protocol: derived chunking, exclusions, zero entries, flags ---

#[test]
fn neg_excluded_entry_included() {
    let fx = base(50);
    let mut wide = fx.clone();
    wide.excluded.clear();
    wide.recount();
    let proof = wide.prove();
    wide.verify(&proof).unwrap();
    // The verifier's X skips entry 5, with the prover's sum or its own.
    for sum in [&wide.sum, &fx.sum] {
        let v = Fixture {
            sum: sum.clone(),
            ..fx.clone()
        };
        assert!(v.verify(&proof).is_err());
    }
}

#[test]
fn neg_zero_entry_omitted() {
    let fx = base(51);
    let mut short = fx.clone();
    short.zeros.pop();
    short.zero_keys.pop();
    short.recount();
    let proof = short.prove();
    short.verify(&proof).unwrap();
    for sum in [&short.sum, &fx.sum] {
        let v = Fixture {
            sum: sum.clone(),
            ..fx.clone()
        };
        assert!(stark_err(v.verify(&proof)));
    }
}

/// A published `f~`, an entry's `e` or a zero entry's `e` changed after proving.
#[test]
fn neg_public_entry_changed_after_proving() {
    let fx = base(52);
    let proof = fx.prove();
    let mut flag = fx.clone();
    flag.log[7].flag = (flag.log[7].flag + 1) % P;
    let mut e = fx.clone();
    e.log[8].ballot.e[1] = (e.log[8].ballot.e[1] + 1) % P;
    let mut z = fx.clone();
    z.zeros[0].ballot.e[0] = (z.zeros[0].ballot.e[0] + 1) % P;
    for (what, v) in [("flag", flag), ("e", e), ("zero e", z)] {
        assert!(stark_err(v.verify(&proof)), "{what}");
    }
}

#[test]
fn neg_chunk_count_not_derived() {
    let fx = base(42);
    let proof = fx.prove();
    let narrow = fx.clone().with_cap(4);
    assert!(chain_err(fx.verify(&narrow.prove())));
    let blob = fx.blob(&proof);
    let mut extra = blob.clone();
    extra.insert(1, blob[1].clone());
    let mut fewer = blob.clone();
    fewer.remove(1);
    for b in [extra, fewer, vec![]] {
        assert!(chain_err(fx.verify(&encode_blob(&b).unwrap())));
    }
    // A middle chunk without `C_{k+1}`, or the last one with it.
    let mut a = blob.clone();
    a[1].0 = None;
    let mut b = blob.clone();
    b[3].0 = Some([7; 32]);
    for x in [a, b] {
        assert!(chain_err(fx.verify(&encode_blob(&x).unwrap())));
    }
}

/// A prover chunking by budget 7 where the verifier derives budget 6, and chunks swapped.
#[test]
fn neg_chunks_spliced_or_reordered() {
    let fx = base(44);
    let wide = fx.clone().with_cap(7);
    let proof = wide.prove();
    wide.verify(&proof).unwrap();
    assert!(fx.verify(&proof).is_err());
    let blob = fx.blob(&fx.prove());
    let mut swapped = blob.clone();
    swapped.swap(1, 2);
    assert!(stark_err(fx.verify(&encode_blob(&swapped).unwrap())));
    // Chunk 1 of a tally under another freeze digest.
    let other = TallyProver::new(fx.params())
        .prove_with_salts(
            &TallyPublic {
                freeze: [9; 32],
                ..fx.public()
            },
            &fx.secrets(),
            &fx.salts(),
        )
        .unwrap();
    let mut spliced = blob.clone();
    spliced[1] = fx.blob(&other)[1].clone();
    assert!(stark_err(fx.verify(&encode_blob(&spliced).unwrap())));
}

// --- chunk-level cheats: new groups ---

/// Row `r`'s weight raised by `df`, `acc` and the end following.
fn f_shifted(
    p: &ChunkPublic,
    w: &ChunkWitness,
    item: usize,
    df: u64,
) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let r = row_of(p, Row::Item(item));
    cheat(p, w, NO_INPUTS, &|air, t| {
        let f = air.layout().f;
        *cell(t, r, f) += Val::from_u64(df);
        fill_acc(air, t);
    })
}

#[test]
fn neg_tal_flag_wrong_weight() {
    let (p, w) = middle(60);
    let (q, traces) = f_shifted(&p, &w, 1, 1);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_flag_wrong_weight_verifies() {
    let (p, w) = middle(60);
    let (q, traces) = f_shifted(&p, &w, 1, 1);
    with_disabled(&[TAL_FLAG], || run_traces(&q, traces, &q)).unwrap();
}

/// Item 2 weighted with the pad of another entry of its block (chunk `c + 1`).
fn other_chunk_of_block(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let Item::Log { pos, .. } = p.items[2] else {
        unreachable!()
    };
    let block = pad_block(p.warden, &w.kf, pos / 8);
    let (c, other) = ((pos % 8) as usize, ((pos + 1) % 8) as usize);
    let df = (Val::from_u64(block[c]) - Val::from_u64(block[other])).as_canonical_u64();
    assert_ne!(df, 0);
    f_shifted(&p, &w, 2, df)
}

#[test]
fn neg_tal_flag_pad_of_another_entry() {
    let (q, traces) = other_chunk_of_block(61);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_flag_pad_of_another_entry_verifies() {
    let (q, traces) = other_chunk_of_block(61);
    with_disabled(&[TAL_FLAG], || run_traces(&q, traces, &q)).unwrap();
}

/// A zero entry counted twice: weight 2.
#[test]
fn neg_tal_zw_zero_share_weighted() {
    let (p, w) = last(62);
    let (q, traces) = f_shifted(&p, &w, 0, 1);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_zw_zero_share_weighted_verifies() {
    let (p, w) = last(62);
    let (q, traces) = f_shifted(&p, &w, 0, 1);
    with_disabled(&[TAL_ZW], || run_traces(&q, traces, &q)).unwrap();
}

/// Item 2 added unweighted (`s` instead of `f·s`); `f` itself stays honest.
fn wrong_product(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let r = row_of(&p, Row::Item(2));
    cheat(&p, &w, NO_INPUTS, &|air, t| {
        let l = air.layout();
        let pre = air.preprocessed::<Val>();
        let q = air.pre_layout();
        let f = *cell(t, r, l.f);
        assert_ne!(f, Val::ONE);
        let height = t.values.len() / t.width;
        for lane in 0..air.lanes() {
            let mask: Val = (0..8)
                .map(|x| {
                    *cell(t, r, l.out + 16 + 8 * lane + x)
                        * Val::from_u64(((1u128 << (16 * x)) % u128::from(P)) as u64)
                })
                .sum();
            let s = pre.values[r * q.width + q.e + lane] - mask;
            for rr in r + 1..height {
                *cell(t, rr, l.acc + lane) += (Val::ONE - f) * s;
            }
        }
    })
}

#[test]
fn neg_tal_sum_wrong_product() {
    let (q, traces) = wrong_product(63);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_sum_wrong_product_verifies() {
    let (q, traces) = wrong_product(63);
    with_disabled(&[TAL_SUM], || run_traces(&q, traces, &q)).unwrap();
}

/// The prover keeps the honest `acc` and end but proves against a changed `e`.
fn e_changed(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let traces = Statement::new(&p, CAP)
        .unwrap()
        .traces(&chunk_inputs(&p, &w));
    let mut q = p.clone();
    let Item::Log { ballot, .. } = &mut q.items[2] else {
        unreachable!()
    };
    ballot.e[1] = (ballot.e[1] + 1) % P;
    (q, traces)
}

#[test]
fn neg_tal_sum_e_changed() {
    let (q, traces) = e_changed(64);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_sum_e_changed_verifies() {
    let (q, traces) = e_changed(64);
    with_disabled(&[TAL_SUM], || run_traces(&q, traces, &q)).unwrap();
}

const OTHER_KF: [u8; 32] = [0x99; 32];

/// The pad rows absorb another key while `kf` (and the tag row) stay honest.
fn pads_of_another_key(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    cheat(
        &p,
        &w,
        &|q, inp| {
            for row in q.rows() {
                if let Row::Pad(j) = row {
                    inp[perm_of(q, row)] =
                        crate::native::padded_state(&pad_input(q.warden, &OTHER_KF, j));
                }
            }
        },
        NO_TRACE,
    )
}

#[test]
fn neg_tal_kf_pads_of_another_key() {
    let (q, traces) = pads_of_another_key(65);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_kf_pads_of_another_key_verifies() {
    let (q, traces) = pads_of_another_key(65);
    with_disabled(&[TAL_KF], || run_traces(&q, traces, &q)).unwrap();
}

/// As above, with `kf` switching to the other key after the tag row: only the carry sees it.
fn kf_switched(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let tag = row_of(&p, Row::Tag);
    cheat(
        &p,
        &w,
        &|q, inp| {
            for row in q.rows() {
                if let Row::Pad(j) = row {
                    inp[perm_of(q, row)] =
                        crate::native::padded_state(&pad_input(q.warden, &OTHER_KF, j));
                }
            }
        },
        &|air, t| {
            let kf = air.layout().kf;
            let height = t.values.len() / t.width;
            for r in tag + 1..height {
                for x in 0..16 {
                    let limb = u64::from(OTHER_KF[2 * x]) | u64::from(OTHER_KF[2 * x + 1]) << 8;
                    *cell(t, r, kf + x) = Val::from_u64(limb);
                }
            }
        },
    )
}

#[test]
fn neg_tal_kfc_kf_switched() {
    let (q, traces) = kf_switched(66);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_kfc_kf_switched_verifies() {
    let (q, traces) = kf_switched(66);
    with_disabled(&[TAL_KFC], || run_traces(&q, traces, &q)).unwrap();
}

/// Another `Kf` everywhere (tag and pads) against the public `hf` of the real one.
fn kf_not_hf(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, mut w) = middle(seed);
    w.kf = OTHER_KF;
    cheat(&p, &w, NO_INPUTS, NO_TRACE)
}

#[test]
fn neg_tal_hf_kf_does_not_match() {
    let (q, traces) = kf_not_hf(67);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
    let (p, mut w) = middle(67);
    w.kf = OTHER_KF;
    assert!(matches!(
        prove_chunk(&p, &w, CAP),
        Err(TallyError::RelationV2(RelationError::Hf))
    ));
}

#[test]
fn kill_tal_hf_kf_does_not_match_verifies() {
    let (q, traces) = kf_not_hf(67);
    with_disabled(&[TAL_HF], || run_traces(&q, traces, &q)).unwrap();
}

/// The second pad row hashes block `j + 1` in place of `j`.
fn pad_of_another_block(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let kf = w.kf;
    cheat(
        &p,
        &w,
        &move |q, inp| {
            let row = *q
                .rows()
                .iter()
                .filter(|r| matches!(r, Row::Pad(_)))
                .nth(1)
                .unwrap();
            let Row::Pad(j) = row else { unreachable!() };
            inp[perm_of(q, row)] = crate::native::padded_state(&pad_input(q.warden, &kf, j + 1));
        },
        NO_TRACE,
    )
}

#[test]
fn neg_tal_bidx_pad_of_another_block() {
    let (q, traces) = pad_of_another_block(68);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_bidx_pad_of_another_block_verifies() {
    let (q, traces) = pad_of_another_block(68);
    with_disabled(&[TAL_BIDX], || run_traces(&q, traces, &q)).unwrap();
}

/// The first pad row absorbs `msg` in place of its honest block (the trace and the end follow).
fn first_pad_absorbs(
    seed: u64,
    msg: impl Fn(u8, &[u8; 32], u32) -> Vec<u8> + 'static,
) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let kf = w.kf;
    cheat(
        &p,
        &w,
        &move |q, inp| {
            let row = *(q.rows().iter())
                .find(|r| matches!(r, Row::Pad(_)))
                .unwrap();
            let Row::Pad(j) = row else { unreachable!() };
            inp[perm_of(q, row)] = crate::native::padded_state(&msg(q.warden, &kf, j));
        },
        NO_TRACE,
    )
}

/// Block `j + 2^32`: its low word is `j`, which is all `TAL-BIDX` reads.
fn pad_high_block_word(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    first_pad_absorbs(seed, |i, kf, j| {
        let mut m = pad_input(i, kf, j).to_vec();
        m[40] = 1;
        m
    })
}

#[test]
fn neg_tal_blk_pad_high_block_word() {
    let (q, traces) = pad_high_block_word(71);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_blk_pad_high_block_word_verifies() {
    let (q, traces) = pad_high_block_word(71);
    with_disabled(&[TAL_BLK], || run_traces(&q, traces, &q)).unwrap();
}

/// A pad message one byte longer than the 44 bytes of `76 02 0A i || Kf || j`.
fn pad_longer(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    first_pad_absorbs(seed, |i, kf, j| {
        let mut m = pad_input(i, kf, j).to_vec();
        m.push(0x42);
        m
    })
}

#[test]
fn neg_tal_blk_pad_longer_message() {
    let (q, traces) = pad_longer(72);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_blk_pad_longer_message_verifies() {
    let (q, traces) = pad_longer(72);
    with_disabled(&[TAL_BLK], || run_traces(&q, traces, &q)).unwrap();
}

/// A pad row under the tag's header kind: `76 02 0B i || Kf || j`.
fn pad_with_tag_kind(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    first_pad_absorbs(seed, |i, kf, j| {
        let mut m = pad_input(i, kf, j).to_vec();
        m[2] = KIND_FLAG_TAG;
        m
    })
}

#[test]
fn neg_tal_idx_pad_with_tag_kind() {
    let (q, traces) = pad_with_tag_kind(73);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_idx_pad_with_tag_kind_verifies() {
    let (q, traces) = pad_with_tag_kind(73);
    with_disabled(&[TAL_IDX], || run_traces(&q, traces, &q)).unwrap();
}

/// The tag row absorbs `76 02 0B i || Kf || 42`, and the public `hf` is that message's digest.
fn tag_longer(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let kf = w.kf;
    cheat(
        &p,
        &w,
        &move |q, inp| {
            let mut m = tag_input(q.warden, &kf).to_vec();
            m.push(0x42);
            let at = perm_of(q, Row::Tag);
            inp[at] = crate::native::padded_state(&m);
            let out = crate::native::permute(&inp[at]);
            let bytes: Vec<u8> = out[..4].iter().flat_map(|l| l.to_le_bytes()).collect();
            q.hf.copy_from_slice(&bytes);
        },
        NO_TRACE,
    )
}

#[test]
fn neg_tal_blk_tag_longer_message() {
    let (q, traces) = tag_longer(74);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_blk_tag_longer_message_verifies() {
    let (q, traces) = tag_longer(74);
    with_disabled(&[TAL_BLK], || run_traces(&q, traces, &q)).unwrap();
}

/// Pad `c` of the first pad row and the rows it carries to raised by one.
fn pad_forged(seed: u64, from_next_row: bool) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    let rows = p.rows();
    let pr = rows.iter().position(|r| matches!(r, Row::Pad(_))).unwrap();
    let end = pr
        + 1
        + rows[pr + 1..]
            .iter()
            .position(|r| matches!(r, Row::Pad(_)))
            .unwrap();
    let Row::Item(v) = rows[pr + 1] else {
        unreachable!()
    };
    let Item::Log { pos, .. } = p.items[v] else {
        unreachable!()
    };
    let start = if from_next_row { pr + 1 } else { pr };
    cheat(&p, &w, NO_INPUTS, &move |air, t| {
        let pads = air.layout().pads;
        for r in start..end {
            *cell(t, r, pads + (pos % 8) as usize) += Val::ONE;
        }
        refill(air, t);
    })
}

#[test]
fn neg_tal_pad_forged_on_pad_row() {
    let (q, traces) = pad_forged(69, false);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_pad_forged_on_pad_row_verifies() {
    let (q, traces) = pad_forged(69, false);
    with_disabled(&[TAL_PAD], || run_traces(&q, traces, &q)).unwrap();
}

#[test]
fn neg_tal_pkeep_pad_changed_after_pad_row() {
    let (q, traces) = pad_forged(70, true);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_pkeep_pad_changed_after_pad_row_verifies() {
    let (q, traces) = pad_forged(70, true);
    with_disabled(&[TAL_PKEEP], || run_traces(&q, traces, &q)).unwrap();
}

// --- chunk-level cheats: the groups v2 shares with v1 ---

fn wrong_key(seed: u64) -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle(seed);
    w.keys[1][7] ^= 0x10;
    reclaim(&mut p, &mut w);
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_h_wrong_key() {
    let (p, inputs) = wrong_key(11);
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_h_wrong_key_verifies() {
    let (p, inputs) = wrong_key(11);
    with_disabled(&[TAL_H], || run(&p, &inputs)).unwrap();
}

/// Item 1's `h` and `e` come from a stream over item 0's ctx; the log shows its own ctx.
fn ctx_of_another_item(seed: u64) -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, w) = middle(seed);
    let ctx0 = p.items[0].ballot().ctx;
    let b = make_ballot(WARDEN, w.keys[1], ctx0, &[5, 6]).public;
    let mut q = p.clone();
    for c in [&mut p, &mut q] {
        let Item::Log { ballot, .. } = &mut c.items[1] else {
            unreachable!()
        };
        ballot.e = b.e.clone();
        ballot.h = b.h;
    }
    let Item::Log { ballot, .. } = &mut q.items[1] else {
        unreachable!()
    };
    ballot.ctx = ctx0;
    let mut w = w;
    reclaim(&mut q, &mut w);
    p.end = q.end.clone();
    (p, chunk_inputs(&q, &w))
}

#[test]
fn neg_tal_ctx_of_another_item() {
    let (p, inputs) = ctx_of_another_item(16);
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_ctx_of_another_item_verifies() {
    let (p, inputs) = ctx_of_another_item(16);
    with_disabled(&[TAL_CTX], || run(&p, &inputs)).unwrap();
}

/// Every block hashes warden 5's index while the public index is 4.
fn other_index() -> (ChunkPublic, Vec<[u64; 25]>) {
    let fx = Fixture::new(18, WARDEN + 1, 2, 12, &[5], 2);
    let (mut p, w) = fx.chunks().swap_remove(1);
    let inputs = chunk_inputs(&p, &w);
    p.warden = WARDEN;
    (p, inputs)
}

#[test]
fn neg_tal_idx_other_index() {
    let (p, inputs) = other_index();
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_idx_other_index_verifies() {
    let (p, inputs) = other_index();
    with_disabled(&[TAL_IDX], || run(&p, &inputs)).unwrap();
}

/// Item 1 absorbs `0x1E` instead of the SHAKE pad byte; `h` and the sum follow that block.
fn pad_1e(seed: u64) -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(seed);
    cheat(
        &p,
        &w,
        &|q, inp| {
            let at = perm_of(q, Row::Item(1));
            // Byte 68 (lane 8, byte 4): the pad 0x1F becomes 0x1E.
            inp[at][8] ^= 0x01 << 32;
            let out = crate::native::permute(&inp[at]);
            let bytes: Vec<u8> = out[..4].iter().flat_map(|l| l.to_le_bytes()).collect();
            let Item::Log { ballot, .. } = &mut q.items[1] else {
                unreachable!()
            };
            ballot.h.copy_from_slice(&bytes);
        },
        NO_TRACE,
    )
}

#[test]
fn neg_tal_blk_pad_1e() {
    let (q, traces) = pad_1e(19);
    assert_rejected(|| run_traces(&q, traces, &q), OOD);
}

#[test]
fn kill_tal_blk_pad_1e_verifies() {
    let (q, traces) = pad_1e(19);
    with_disabled(&[TAL_BLK], || run_traces(&q, traces, &q)).unwrap();
}

#[test]
fn neg_tal_recv_output_limb_forged() {
    let (p, w) = middle(20);
    let st = Statement::new(&p, CAP).unwrap();
    let mut traces = st.traces(&chunk_inputs(&p, &w));
    let l = st.tally().layout();
    // Capacity output lane 20 of item 1's row: no other constraint reads it.
    *cell(&mut traces[0], row_of(&p, Row::Item(1)), l.out + 4 * 20) += Val::ONE;
    assert_rejected(|| run_traces(&p, traces, &p), "Lookup");
}

/// Both boundaries hashed under another `T` (or index), claimed under this chunk's.
fn shifted_boundaries(t: Option<[u8; 32]>, dk: u32) -> (ChunkPublic, Vec<[u64; 25]>) {
    let (p, w) = middle(34);
    let mut q = p.clone();
    q.t = t.unwrap_or(p.t);
    q.k += dk;
    let inputs = chunk_inputs(&q, &w);
    let mut v = p.clone();
    v.c_in = Some(commit(WARDEN, &q.t, q.k, &w.s_in, &w.r_in));
    v.end = ChunkEnd::Commit(commit(WARDEN, &q.t, q.k + 1, &w.s_out, &w.r_out));
    (v, inputs)
}

#[test]
fn neg_tal_t_other_context() {
    let (p, inputs) = shifted_boundaries(Some([0x33; 32]), 0);
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_t_other_context_verifies() {
    let (p, inputs) = shifted_boundaries(Some([0x33; 32]), 0);
    with_disabled(&[TAL_T], || run(&p, &inputs)).unwrap();
}

#[test]
fn neg_tal_k_other_boundary_index() {
    let (p, inputs) = shifted_boundaries(None, 1);
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_k_other_boundary_index_verifies() {
    let (p, inputs) = shifted_boundaries(None, 1);
    with_disabled(&[TAL_K], || run(&p, &inputs)).unwrap();
}

/// Chunk 0 with 5 added to lane 0 of every `acc` row, and `C_1` committing to the result.
fn nonzero_start() -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = base(35).chunks().swap_remove(0);
    assert_eq!(p.c_in, None);
    cheat(&p, &w, NO_INPUTS, &|air, t| {
        let acc = air.layout().acc;
        let height = t.values.len() / t.width;
        for r in 0..height {
            *cell(t, r, acc) += Val::from_u64(5);
        }
    })
}

#[test]
fn neg_tal_zero_nonzero_start() {
    let (p, traces) = nonzero_start();
    assert_rejected(|| run_traces(&p, traces, &p), OOD);
}

#[test]
fn kill_tal_zero_nonzero_start_verifies() {
    let (p, traces) = nonzero_start();
    with_disabled(&[TAL_ZERO], || run_traces(&p, traces, &p)).unwrap();
}

/// The chunk claims `C_k` but row 0 opens another subtotal.
fn c_in_not_opened() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle(22);
    w.s_in = add(&w.s_in, &[0, 7]);
    reclaim(&mut p, &mut w);
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_cin_other_subtotal() {
    let (p, inputs) = c_in_not_opened();
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_cin_other_subtotal_verifies() {
    let (p, inputs) = c_in_not_opened();
    with_disabled(&[TAL_CIN], || run(&p, &inputs)).unwrap();
}

/// `C_{k+1}` commits to `S_out` plus `d` in lane 0 (`d = p` keeps the field value).
fn s_out_shifted(seed: u64, d: u64) -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle_small(seed);
    let mut s = w.s_out.clone();
    if d == P {
        assert!(s[0] < u64::MAX - P);
        s[0] += P;
    } else {
        s = add(&s, &[d, 0]);
    }
    w.s_out = s.clone();
    p.end = ChunkEnd::Commit(commit(WARDEN, &p.t, p.k + 1, &s, &w.r_out));
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_open_s_out_plus_one() {
    let (p, inputs) = s_out_shifted(23, 1);
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_open_s_out_plus_one_verifies() {
    let (p, inputs) = s_out_shifted(23, 1);
    with_disabled(&[TAL_OPEN], || run(&p, &inputs)).unwrap();
}

#[test]
fn neg_tal_canon_s_out_plus_p() {
    let (p, inputs) = s_out_shifted(24, P);
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_canon_s_out_plus_p_verifies() {
    let (p, inputs) = s_out_shifted(24, P);
    with_disabled(&[TAL_CANON], || run(&p, &inputs)).unwrap();
}

/// `C_k` hashes lane 0 of `S_k` as `S + p`; row 0 opens it to the same field element.
fn s_in_plus_p() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle_small(28);
    assert!(w.s_in[0] < u64::MAX - P);
    w.s_in[0] += P;
    p.c_in = Some(commit(WARDEN, &p.t, p.k, &w.s_in, &w.r_in));
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_canon_s_in_plus_p() {
    let (p, inputs) = s_in_plus_p();
    assert_rejected(|| run(&p, &inputs), OOD);
}

#[test]
fn kill_tal_canon_s_in_plus_p_verifies() {
    let (p, inputs) = s_in_plus_p();
    with_disabled(&[TAL_CANON], || run(&p, &inputs)).unwrap();
}

#[test]
fn neg_tal_cout_other_commitment() {
    let (p, w) = middle(25);
    let mut q = p.clone();
    q.end = ChunkEnd::Commit(commit(WARDEN, &p.t, p.k + 1, &[1, 2], &[0; 32]));
    assert_rejected(|| verify(&q, &prove(&p, &w)), "");
    let inputs = chunk_inputs(&p, &w);
    assert_rejected(
        || run_traces(&q, Statement::new(&q, CAP)?.traces(&inputs), &q),
        OOD,
    );
}

#[test]
fn kill_tal_cout_other_commitment_verifies() {
    let (p, w) = middle(25);
    let mut q = p.clone();
    q.end = ChunkEnd::Commit(commit(WARDEN, &p.t, p.k + 1, &[1, 2], &[0; 32]));
    let inputs = chunk_inputs(&p, &w);
    with_disabled(&[TAL_COUT], || {
        run_traces(&q, Statement::new(&q, CAP)?.traces(&inputs), &q)
    })
    .unwrap();
}

fn other_sum(p: &ChunkPublic) -> ChunkPublic {
    let ChunkEnd::Reveal(s) = &p.end else {
        unreachable!()
    };
    let mut q = p.clone();
    q.end = ChunkEnd::Reveal(add(s, &[1, 0]));
    q
}

#[test]
fn neg_tal_reveal_wrong_final_sum() {
    let (p, w) = last(26);
    let q = other_sum(&p);
    assert_rejected(|| verify(&q, &prove(&p, &w)), "");
    let inputs = chunk_inputs(&p, &w);
    assert_rejected(
        || run_traces(&q, Statement::new(&q, CAP)?.traces(&inputs), &q),
        OOD,
    );
}

#[test]
fn kill_tal_reveal_wrong_final_sum_verifies() {
    let (p, w) = last(26);
    let q = other_sum(&p);
    let inputs = chunk_inputs(&p, &w);
    with_disabled(&[TAL_REVEAL], || {
        run_traces(&q, Statement::new(&q, CAP)?.traces(&inputs), &q)
    })
    .unwrap();
}

/// The prover refuses cheats natively before building traces.
#[test]
fn prover_checks_the_relation() {
    let (p, w) = middle(27);
    let mut w2 = w.clone();
    w2.keys[0][0] ^= 1;
    assert!(matches!(
        prove_chunk(&p, &w2, CAP),
        Err(TallyError::RelationV2(RelationError::H(0)))
    ));
    let mut q = p.clone();
    let Item::Log { flag, .. } = &mut q.items[3] else {
        unreachable!()
    };
    *flag = (*flag + 1) % P;
    assert!(matches!(
        prove_chunk(&q, &w, CAP),
        Err(TallyError::RelationV2(RelationError::Sum))
    ));
    let (p, mut w) = base(28).chunks().swap_remove(0);
    w.s_in[0] = 1;
    assert!(matches!(
        prove_chunk(&p, &w, CAP),
        Err(TallyError::RelationV2(RelationError::ZeroStart))
    ));
    // A chunk mixing log and zero items, or over the budget.
    let (mut p, w) = middle(29);
    p.items[0] = Item::Zero(p.items[0].ballot().clone());
    assert!(matches!(
        prove_chunk(&p, &w, CAP),
        Err(TallyError::RelationV2(RelationError::Shape))
    ));
    let (p, w) = middle(29);
    assert!(matches!(
        prove_chunk(&p, &w, CAP - 1),
        Err(TallyError::RelationV2(RelationError::Shape))
    ));
}
