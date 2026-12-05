//! Honest proofs, the chain, and a negative test per cheat; each `kill_*` test turns off the
//! group that rejects a cheat and shows the cheat then verifies. Run in release: debug builds
//! check constraints in the prover and panic first.

use std::panic::{AssertUnwindSafe, catch_unwind};

use circuit::stark::StarkError;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::Val;
use crate::air::*;
use crate::chunk::*;
use crate::groups::with_disabled;
use crate::native::*;

const WARDEN: u8 = 4;
const EID: [u8; 32] = [0xE1; 32];

/// Chunk `k` of a chain of `chunks` chunks of `n` ballots each.
fn honest(
    n: usize,
    lanes: usize,
    k: usize,
    chunks: usize,
    seed: u64,
) -> (ChunkPublic, ChunkWitness) {
    let mut rng = StdRng::seed_from_u64(seed);
    let ballots = random_ballots(&mut rng, WARDEN, lanes, chunks * n);
    let (_, mut parts) = chain(EID, WARDEN, lanes, &ballots, n, || salt(&mut rng));
    parts.swap_remove(k)
}

fn salt(rng: &mut StdRng) -> [u8; 32] {
    let mut r = [0u8; 32];
    rng.fill_bytes(&mut r);
    r
}

/// A middle chunk: both ends are commitments.
fn middle(seed: u64) -> (ChunkPublic, ChunkWitness) {
    honest(3, 2, 1, 3, seed)
}

/// `s_in` plus the shares under `keys`, whatever the public `h`.
fn sum_with(p: &ChunkPublic, keys: &[[u8; 32]], s_in: &[u64]) -> Vec<u64> {
    let mut s = s_in.to_vec();
    for (b, k) in p.ballots.iter().zip(keys) {
        let (_, masks) = open(p.warden, k, &b.ctx, p.lanes);
        let d: Vec<u64> = b.e.iter().zip(&masks).map(|(&e, &m)| share(e, m)).collect();
        s = add(&s, &d);
    }
    s
}

/// Recomputes `s_out` from the witness keys and claims the end for it.
fn reclaim(p: &mut ChunkPublic, w: &mut ChunkWitness) {
    w.s_out = sum_with(p, &w.keys, &w.s_in);
    p.end = match p.end {
        ChunkEnd::Commit(_) => {
            ChunkEnd::Commit(commit(p.warden, &p.t, p.k + 1, &w.s_out, &w.r_out))
        }
        ChunkEnd::Reveal(_) => ChunkEnd::Reveal(w.s_out.clone()),
    };
}

/// Proves `traces` against `prover`'s statement, no native checks; verifies against `verifier`.
fn run_traces(
    prover: &ChunkPublic,
    mut traces: Vec<RowMajorMatrix<Val>>,
    verifier: &ChunkPublic,
) -> Result<(), TallyError> {
    let st = Statement::new(prover)?;
    let pd = st.setup()?;
    let bytes = encode(&st.prove(&pd, &mut traces)?)?;
    verify_chunk(verifier, &bytes)
}

fn run(
    prover: &ChunkPublic,
    inputs: &[[u64; 25]],
    verifier: &ChunkPublic,
) -> Result<(), TallyError> {
    run_traces(prover, Statement::new(prover)?.traces(inputs), verifier)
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

fn prove(p: &ChunkPublic, w: &ChunkWitness) -> Vec<u8> {
    prove_chunk(p, w).unwrap()
}

/// A proved chain of `7` ballots in chunks of `3`, with its context.
fn proved_chain(
    seed: u64,
    eid: [u8; 32],
) -> (
    TallyContext,
    Vec<ChunkClaim>,
    Vec<(ChunkPublic, ChunkWitness)>,
) {
    let mut rng = StdRng::seed_from_u64(seed);
    let ballots = random_ballots(&mut rng, WARDEN, 2, 7);
    let (ctx, parts) = chain(eid, WARDEN, 2, &ballots, 3, || salt(&mut rng));
    let claims = parts
        .iter()
        .map(|(p, w)| ChunkClaim::of(p, prove(p, w)))
        .collect();
    (ctx, claims, parts)
}

fn chain_err(r: Result<Vec<u64>, TallyError>) -> bool {
    matches!(r, Err(TallyError::Chain(_)))
}

fn stark_err(r: Result<Vec<u64>, TallyError>) -> bool {
    matches!(r, Err(TallyError::Stark(_)))
}

// --- honest proofs ---

/// Middle chunks (both ends committed) and single-chunk counts (zero start, revealed end).
#[test]
fn honest_chunks_verify() {
    for (n, lanes) in [1usize, 2, 64]
        .into_iter()
        .flat_map(|n| [1, 2, 6].map(|l| (n, l)))
    {
        for (k, chunks) in [(1, 3), (0, 1)] {
            let (p, w) = honest(n, lanes, k, chunks, (n * 10 + lanes) as u64);
            verify_chunk(&p, &prove(&p, &w))
                .unwrap_or_else(|e| panic!("n {n} L {lanes} k {k}/{chunks}: {e}"));
        }
    }
}

#[test]
fn three_chunk_chain_reveals_the_native_sum() {
    let lanes = 2;
    let mut rng = StdRng::seed_from_u64(77);
    let mut want = vec![0u64; lanes];
    let ballots: Vec<Counted> = (0..7)
        .map(|_| {
            let (k, c) = (salt(&mut rng), salt(&mut rng));
            let s: Vec<u64> = (0..lanes).map(|_| rng.next_u64() >> 40).collect();
            want = add(&want, &s);
            make_ballot(WARDEN, k, c, &s)
        })
        .collect();
    let (ctx, parts) = chain(EID, WARDEN, lanes, &ballots, 3, || salt(&mut rng));
    assert_eq!(parts.len(), 3);
    let claims: Vec<ChunkClaim> = parts
        .iter()
        .map(|(p, w)| ChunkClaim::of(p, prove(p, w)))
        .collect();
    assert_eq!(verify_tally(&ctx, &claims).unwrap(), want);
}

#[test]
fn wire_is_strict() {
    let (p, w) = honest(1, 1, 0, 1, 3);
    let bytes = prove(&p, &w);
    assert_eq!(bytes[0], TALLY_PROOF_VERSION);
    let mut other = bytes.clone();
    other[0] = circuit::wire::PROOF_VERSION;
    assert!(matches!(verify_chunk(&p, &other), Err(TallyError::Wire(_))));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        verify_chunk(&p, &trailing),
        Err(TallyError::Wire(_))
    ));
    assert!(verify_chunk(&p, &bytes[..bytes.len() - 1]).is_err());
}

/// The ballot circuit's profiles keep 100 conjectured bits up to 64 ballots a chunk and lose
/// them above (README §Security); prints the bits and the grinding that would restore them.
#[test]
fn security_bits_of_measured_shapes() {
    let (p, _) = middle(5);
    for n in [1usize, 64, 128, 512, 4096] {
        let q = ChunkPublic {
            ballots: vec![p.ballots[0].clone(); n],
            ..p.clone()
        };
        let st = Statement::new(&q).unwrap();
        let b = crate::security::bits(&st);
        eprintln!(
            "{} n={n} heights {:?}: {b}",
            circuit::config::PROFILE,
            st.heights
        );
        if n <= 64 {
            assert!(b.conjectured >= 100.0, "n {n}: {b}");
        }
        assert!(b.fix_for_100.is_some(), "n {n}: {b}");
    }
}

// --- TAL-H: wrong key ---

fn wrong_key() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle(11);
    w.keys[1][7] ^= 0x10;
    reclaim(&mut p, &mut w);
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_h_wrong_key() {
    let (p, inputs) = wrong_key();
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_h_wrong_key_verifies() {
    let (p, inputs) = wrong_key();
    with_disabled(&[TAL_H], || run(&p, &inputs, &p)).unwrap();
}

// --- e: public, preprocessed, summed by TAL-SUM ---

#[test]
fn neg_e_changed_after_proving() {
    let (p, w) = middle(12);
    let bytes = prove(&p, &w);
    let mut q = p.clone();
    q.ballots[1].e[0] = (q.ballots[1].e[0] + 1) % P;
    assert_rejected(|| verify_chunk(&q, &bytes), "");
}

/// The prover keeps the honest `acc` (and `C_out`) but proves against changed `e`.
fn e_changed() -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(13);
    let traces = Statement::new(&p).unwrap().traces(&chunk_inputs(&p, &w));
    let mut q = p.clone();
    q.ballots[2].e[1] = (q.ballots[2].e[1] + 1) % P;
    (q, traces)
}

#[test]
fn neg_tal_sum_e_changed() {
    let (q, traces) = e_changed();
    assert_rejected(|| run_traces(&q, traces, &q), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_sum_e_changed_verifies() {
    let (q, traces) = e_changed();
    with_disabled(&[TAL_SUM], || run_traces(&q, traces, &q)).unwrap();
}

// --- entries omitted, repeated, reordered or spliced ---

/// A proof over the chunk's entries minus one, verified against the verifier's entries.
#[test]
fn neg_entry_omitted_in_chunk() {
    let (p, w) = honest(64, 2, 1, 3, 14);
    let (mut d, mut dw) = (p.clone(), w.clone());
    d.ballots.remove(10);
    dw.keys.remove(10);
    reclaim(&mut d, &mut dw);
    let bytes = prove(&d, &dw);
    verify_chunk(&d, &bytes).unwrap();
    let mut q = p.clone();
    q.end = d.end.clone();
    assert!(matches!(
        verify_chunk(&q, &bytes),
        Err(TallyError::Stark(_))
    ));
}

/// A proof counting entry 0 twice in place of entry 2.
#[test]
fn neg_entry_repeated_in_chunk() {
    let (p, w) = middle(15);
    let (mut d, mut dw) = (p.clone(), w.clone());
    d.ballots[2] = d.ballots[0].clone();
    dw.keys[2] = dw.keys[0];
    reclaim(&mut d, &mut dw);
    let bytes = prove(&d, &dw);
    let mut q = p.clone();
    q.end = d.end.clone();
    assert_rejected(|| verify_chunk(&q, &bytes), "");
}

/// Claims whose ranges leave a gap, overlap, stop short or come in another order.
#[test]
fn neg_coverage_gap_overlap_short_reordered() {
    let (ctx, claims, _) = proved_chain(30, EID);
    assert_eq!(verify_tally(&ctx, &claims).unwrap().len(), 2);
    let edits: [fn(&mut Vec<ChunkClaim>); 5] = [
        |c| c[1].first += 1,
        |c| c[1].first -= 1,
        |c| c[2].count -= 1,
        |c| c.swap(1, 2),
        |c| {
            c.remove(1);
        },
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let mut c = claims.clone();
        edit(&mut c);
        assert!(chain_err(verify_tally(&ctx, &c)), "edit {i}");
    }
    // The counted set itself has one more entry than the claims cover.
    let mut longer = ctx.clone();
    longer.entries.push(ctx.entries[0].clone());
    assert!(stark_err(verify_tally(&longer, &claims)));
}

/// Chunk 2's proof put in place of chunk 1, ranges kept: its `k`, `C_k` and entries differ.
#[test]
fn neg_chunk_proof_reordered() {
    let (ctx, claims, _) = proved_chain(31, EID);
    let mut c = claims.clone();
    c[1].proof = claims[2].proof.clone();
    assert!(stark_err(verify_tally(&ctx, &c)));
}

/// Chunk 1 of the same ballots counted under another context (another eid) spliced in.
#[test]
fn neg_chunk_spliced_from_another_context() {
    let (ctx, claims, _) = proved_chain(32, EID);
    let (other, theirs, _) = proved_chain(32, [0xE2; 32]);
    assert_eq!(other.entries, ctx.entries);
    assert_ne!(other.t(), ctx.t());
    let mut c = claims.clone();
    c[1] = theirs[1].clone();
    assert!(stark_err(verify_tally(&ctx, &c)));
    // Its own context accepts it.
    verify_tally(&other, &theirs).unwrap();
}

/// The same chain announced with another chunk count: `T` differs, so no proof carries over.
#[test]
fn neg_chunk_count_changed() {
    let (ctx, claims, _) = proved_chain(33, EID);
    let mut c = ctx.clone();
    c.chunks = 4;
    assert!(chain_err(verify_tally(&c, &claims)));
}

// --- TAL-T, TAL-K: boundary commitments bind the context and the index ---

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
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_t_other_context_verifies() {
    let (p, inputs) = shifted_boundaries(Some([0x33; 32]), 0);
    with_disabled(&[TAL_T], || run(&p, &inputs, &p)).unwrap();
}

#[test]
fn neg_tal_k_other_boundary_index() {
    let (p, inputs) = shifted_boundaries(None, 1);
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_k_other_boundary_index_verifies() {
    let (p, inputs) = shifted_boundaries(None, 1);
    with_disabled(&[TAL_K], || run(&p, &inputs, &p)).unwrap();
}

// --- TAL-ZERO: the first chunk starts at 0 ---

/// Chunk 0 with 5 added to lane 0 of every `acc` row, and `C_1` committing to the result.
fn nonzero_start() -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (mut p, mut w) = honest(3, 2, 0, 3, 35);
    assert_eq!(p.c_in, None);
    w.s_out = add(&w.s_out, &[5, 0]);
    p.end = ChunkEnd::Commit(commit(WARDEN, &p.t, 1, &w.s_out, &w.r_out));
    let st = Statement::new(&p).unwrap();
    let mut traces = st.traces(&chunk_inputs(&p, &w));
    let (acc, width) = (st.tally().layout().acc, traces[0].width);
    for row in traces[0].values.chunks_exact_mut(width) {
        row[acc] += Val::from_u64(5);
    }
    (p, traces)
}

#[test]
fn neg_tal_zero_nonzero_start() {
    let (p, traces) = nonzero_start();
    assert_rejected(|| run_traces(&p, traces, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_zero_nonzero_start_verifies() {
    let (p, traces) = nonzero_start();
    with_disabled(&[TAL_ZERO], || run_traces(&p, traces, &p)).unwrap();
}

// --- TAL-CTX: ctx of another ballot ---

/// Ballot 1's `h` and `e` come from a stream over ballot 0's ctx; the log shows its own ctx.
fn ctx_of_another_ballot() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle(16);
    let mut q = p.clone();
    q.ballots[1].ctx = p.ballots[0].ctx;
    let shares: Vec<u64> = (0..p.lanes).map(|l| l as u64 + 5).collect();
    let b = make_ballot(WARDEN, w.keys[1], p.ballots[0].ctx, &shares);
    q.ballots[1].e = b.public.e.clone();
    q.ballots[1].h = b.public.h;
    reclaim(&mut q, &mut w);
    let inputs = chunk_inputs(&q, &w);
    p.ballots[1].e = b.public.e;
    p.ballots[1].h = b.public.h;
    p.end = q.end;
    (p, inputs)
}

#[test]
fn neg_tal_ctx_of_another_ballot() {
    let (p, inputs) = ctx_of_another_ballot();
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_ctx_of_another_ballot_verifies() {
    let (p, inputs) = ctx_of_another_ballot();
    with_disabled(&[TAL_CTX], || run(&p, &inputs, &p)).unwrap();
}

// --- TAL-IDX: warden index ---

#[test]
fn neg_wrong_warden_index_after_proving() {
    let (p, w) = middle(17);
    let bytes = prove(&p, &w);
    let mut q = p.clone();
    q.warden = WARDEN + 1;
    assert_rejected(|| verify_chunk(&q, &bytes), "");
}

/// Every block hashes warden 5's index while the public index is 4 (ballots made for 5).
fn other_index() -> (ChunkPublic, Vec<[u64; 25]>) {
    let mut rng = StdRng::seed_from_u64(18);
    let ballots = random_ballots(&mut rng, WARDEN + 1, 2, 9);
    let (_, mut parts) = chain(EID, WARDEN + 1, 2, &ballots, 3, || salt(&mut rng));
    let (mut p, w) = parts.swap_remove(1);
    let inputs = chunk_inputs(&p, &w);
    p.warden = WARDEN;
    (p, inputs)
}

#[test]
fn neg_tal_idx_other_index() {
    let (p, inputs) = other_index();
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_idx_other_index_verifies() {
    let (p, inputs) = other_index();
    with_disabled(&[TAL_IDX], || run(&p, &inputs, &p)).unwrap();
}

// --- TAL-BLK: padding ---

/// Ballot 1 absorbs `0x1E` instead of the SHAKE pad byte; `h` and `e` follow that block.
fn pad_1e() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, w) = middle(19);
    let mut inputs = chunk_inputs(&p, &w);
    // Byte 68 (lane 8, byte 4): the pad 0x1F becomes 0x1E.
    inputs[2][8] ^= 0x01 << 32;
    let out = permute(&inputs[2]);
    let bytes: Vec<u8> = out[..17].iter().flat_map(|l| l.to_le_bytes()).collect();
    p.ballots[1].h.copy_from_slice(&bytes[..32]);
    let mut sum = w.s_in.clone();
    for (v, b) in p.ballots.iter().enumerate() {
        let masks: Vec<u64> = if v == 1 {
            (0..p.lanes).map(|f| mask_of(&bytes, f)).collect()
        } else {
            open(p.warden, &w.keys[v], &b.ctx, p.lanes).1
        };
        let s: Vec<u64> = b.e.iter().zip(&masks).map(|(&e, &m)| share(e, m)).collect();
        sum = add(&sum, &s);
    }
    p.end = ChunkEnd::Commit(commit(p.warden, &p.t, p.k + 1, &sum, &w.r_out));
    let last = inputs.len() - 1;
    inputs[last] = padded_state(&tally_input(p.warden, &p.t, p.k + 1, &sum, &w.r_out));
    (p, inputs)
}

#[test]
fn neg_tal_blk_pad_1e() {
    let (p, inputs) = pad_1e();
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_blk_pad_1e_verifies() {
    let (p, inputs) = pad_1e();
    with_disabled(&[TAL_BLK], || run(&p, &inputs, &p)).unwrap();
}

// --- TAL-RECV: T_tally's permutation differs from T_keccak's ---

#[test]
fn neg_tal_recv_output_limb_forged() {
    let (p, w) = middle(20);
    let st = Statement::new(&p).unwrap();
    let mut traces = st.traces(&chunk_inputs(&p, &w));
    let l = st.tally().layout();
    // Capacity output lane 20 of ballot 1: no other constraint reads it.
    let at = 2 * traces[0].width + l.out + 4 * 20;
    traces[0].values[at] += Val::ONE;
    assert_rejected(|| run_traces(&p, traces, &p), "Lookup");
}

// --- boundaries: TAL-CIN, TAL-OPEN, TAL-CANON, TAL-COUT, TAL-REVEAL ---

/// Chunk 1 restarted from another subtotal: valid alone, refused in the chain.
#[test]
fn neg_chain_broken() {
    let (ctx, claims, parts) = proved_chain(21, EID);
    verify_tally(&ctx, &claims).unwrap();
    let (mut p, mut w) = parts[1].clone();
    w.s_in = add(&w.s_in, &[1, 0]);
    p.c_in = Some(commit(WARDEN, &p.t, 1, &w.s_in, &w.r_in));
    reclaim(&mut p, &mut w);
    let bytes = prove(&p, &w);
    verify_chunk(&p, &bytes).unwrap();
    let mut c = claims.clone();
    c[1] = ChunkClaim::of(&p, bytes);
    assert!(stark_err(verify_tally(&ctx, &c)));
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
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_cin_other_subtotal_verifies() {
    let (p, inputs) = c_in_not_opened();
    with_disabled(&[TAL_CIN], || run(&p, &inputs, &p)).unwrap();
}

/// `C_{k+1}` commits to `S_out + 1` in lane 0.
fn s_out_plus_one() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle(23);
    w.s_out = add(&w.s_out, &[1, 0]);
    p.end = ChunkEnd::Commit(commit(WARDEN, &p.t, p.k + 1, &w.s_out, &w.r_out));
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_open_s_out_plus_one() {
    let (p, inputs) = s_out_plus_one();
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_open_s_out_plus_one_verifies() {
    let (p, inputs) = s_out_plus_one();
    with_disabled(&[TAL_OPEN], || run(&p, &inputs, &p)).unwrap();
}

/// `C_{k+1}` hashes lane 0 as `S + p`: the same field value, other bytes.
fn s_out_plus_p() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle(24);
    assert!(w.s_out[0] < u64::MAX - P);
    w.s_out[0] += P;
    p.end = ChunkEnd::Commit(commit(WARDEN, &p.t, p.k + 1, &w.s_out, &w.r_out));
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_canon_s_out_plus_p() {
    let (p, inputs) = s_out_plus_p();
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_canon_s_out_plus_p_verifies() {
    let (p, inputs) = s_out_plus_p();
    with_disabled(&[TAL_CANON], || run(&p, &inputs, &p)).unwrap();
}

fn other_c_out(p: &ChunkPublic) -> ChunkPublic {
    let mut q = p.clone();
    q.end = ChunkEnd::Commit(commit(WARDEN, &p.t, p.k + 1, &[1, 2], &[0; 32]));
    q
}

#[test]
fn neg_tal_cout_other_commitment() {
    let (p, w) = middle(25);
    let bytes = prove(&p, &w);
    let q = other_c_out(&p);
    // Other public values give another transcript; any check may fail first.
    assert_rejected(|| verify_chunk(&q, &bytes), "");
    let inputs = chunk_inputs(&p, &w);
    assert_rejected(|| run(&q, &inputs, &q), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_cout_other_commitment_verifies() {
    let (p, w) = middle(25);
    let q = other_c_out(&p);
    let inputs = chunk_inputs(&p, &w);
    with_disabled(&[TAL_COUT], || run(&q, &inputs, &q)).unwrap();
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
    let (p, w) = honest(3, 2, 2, 3, 26);
    let bytes = prove(&p, &w);
    let q = other_sum(&p);
    assert_rejected(|| verify_chunk(&q, &bytes), "");
    let inputs = chunk_inputs(&p, &w);
    assert_rejected(|| run(&q, &inputs, &q), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_reveal_wrong_final_sum_verifies() {
    let (p, w) = honest(3, 2, 2, 3, 26);
    let q = other_sum(&p);
    let inputs = chunk_inputs(&p, &w);
    with_disabled(&[TAL_REVEAL], || run(&q, &inputs, &q)).unwrap();
}

/// The prover refuses cheats natively before building traces.
#[test]
fn prover_checks_the_relation() {
    let (p, w) = middle(27);
    let mut w2 = w.clone();
    w2.keys[0][0] ^= 1;
    assert!(matches!(
        prove_chunk(&p, &w2),
        Err(TallyError::Relation(RelationError::H(0)))
    ));
    let q = other_c_out(&p);
    assert!(matches!(
        prove_chunk(&q, &w),
        Err(TallyError::Relation(RelationError::COut))
    ));
    let (p, mut w) = honest(3, 2, 0, 3, 28);
    w.s_in[0] = 1;
    assert!(matches!(
        prove_chunk(&p, &w),
        Err(TallyError::Relation(RelationError::ZeroStart))
    ));
}
