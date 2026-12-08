//! Honest proofs, the protocol API, ZK, and a negative test per cheat; each `kill_*` test turns
//! off the group that rejects a cheat and shows the cheat then verifies. Run in release: debug
//! builds check constraints in the prover and panic first.

use std::panic::{AssertUnwindSafe, catch_unwind};

use circuit::blind::{BLIND_RING, unmasked_terminal};
use circuit::stark::StarkError;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::Val;
use crate::air::*;
use crate::chunk::*;
use crate::groups::with_disabled;
use crate::native::*;

const WARDEN: u8 = 4;
const EID: [u8; 32] = [0xE1; 32];
const DIGEST: [u8; 32] = [0xD1; 32];

/// `n` random entries for `warden` and their keys.
fn ballots(seed: u64, warden: u8, lanes: usize, n: usize) -> (Vec<BallotPublic>, Vec<[u8; 32]>) {
    let mut rng = StdRng::seed_from_u64(seed);
    random_ballots(&mut rng, warden, lanes, n)
        .into_iter()
        .map(|b| (b.public, b.key))
        .unzip()
}

fn salts(n: usize) -> Vec<[u8; 32]> {
    (0..n).map(|k| [k as u8 + 0x60; 32]).collect()
}

/// Chunk `k` of `chunks` chunks of capacity `n`.
fn honest(
    n: usize,
    lanes: usize,
    k: usize,
    chunks: usize,
    seed: u64,
) -> (ChunkPublic, ChunkWitness) {
    let (entries, keys) = ballots(seed, WARDEN, lanes, chunks * n);
    let mut parts = plan(
        &EID,
        WARDEN,
        lanes,
        &DIGEST,
        &entries,
        &keys,
        n,
        &salts(chunks - 1),
    )
    .unwrap();
    parts.swap_remove(k)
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

fn verify(p: &ChunkPublic, bytes: &[u8]) -> Result<(), TallyError> {
    verify_chunk(p, bytes, CHUNK_CAPACITY)
}

/// Proves `traces` against `prover`'s statement, no native checks; verifies against `verifier`.
fn run_traces(
    prover: &ChunkPublic,
    mut traces: Vec<RowMajorMatrix<Val>>,
    verifier: &ChunkPublic,
) -> Result<(), TallyError> {
    let st = Statement::new(prover, CHUNK_CAPACITY)?;
    let pd = st.setup()?;
    let bytes = encode_chunk(&st.prove(&pd, &mut traces)?)?;
    verify(verifier, &bytes)
}

fn run(
    prover: &ChunkPublic,
    inputs: &[[u64; 25]],
    verifier: &ChunkPublic,
) -> Result<(), TallyError> {
    run_traces(
        prover,
        Statement::new(prover, CHUNK_CAPACITY)?.traces(inputs),
        verifier,
    )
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
    prove_chunk(p, w, CHUNK_CAPACITY).unwrap()
}

/// A counted set with its keys and true sum, under capacity `cap`.
struct Tally {
    params: TallyParams,
    entries: Vec<BallotPublic>,
    keys: Vec<[u8; 32]>,
    sum: Vec<u64>,
}

impl Tally {
    fn new(seed: u64, eid: [u8; 32], n: usize, cap: usize) -> Self {
        let lanes = 2;
        let (entries, keys) = ballots(seed, WARDEN, lanes, n);
        let mut sum = vec![0; lanes];
        for (b, k) in entries.iter().zip(&keys) {
            let (_, masks) = open(WARDEN, k, &b.ctx, lanes);
            sum = add(
                &sum,
                &b.e.iter()
                    .zip(&masks)
                    .map(|(&e, &m)| share(e, m))
                    .collect::<Vec<_>>(),
            );
        }
        Self {
            params: TallyParams::with_capacity(eid, lanes, cap),
            entries,
            keys,
            sum,
        }
    }

    fn chunks(&self) -> usize {
        self.entries.len().div_ceil(self.params.cap())
    }

    fn prove(&self) -> Vec<u8> {
        TallyProver::new(self.params.clone())
            .prove_with_salts(
                WARDEN,
                &DIGEST,
                &self.entries,
                &self.keys,
                &self.sum,
                &salts(self.chunks() - 1),
            )
            .unwrap()
    }

    fn verify(&self, proof: &[u8]) -> Result<(), TallyError> {
        TallyVerifier::new(self.params.clone()).verify(
            WARDEN,
            &DIGEST,
            &self.entries,
            &self.sum,
            proof,
        )
    }

    fn blob(&self, proof: &[u8]) -> Vec<BlobChunk> {
        decode_blob(proof, self.chunks()).unwrap()
    }
}

fn chain_err(r: Result<(), TallyError>) -> bool {
    matches!(r, Err(TallyError::Chain(_)))
}

fn stark_err(r: Result<(), TallyError>) -> bool {
    matches!(r, Err(TallyError::Stark(_)))
}

// --- honest proofs and the protocol API ---

/// Middle chunks (both ends committed) and single-chunk counts (zero start, revealed end).
#[test]
fn honest_chunks_verify() {
    for (n, lanes) in [1usize, 2, 64]
        .into_iter()
        .flat_map(|n| [1, 2, 6].map(|l| (n, l)))
    {
        for (k, chunks) in [(1, 3), (0, 1)] {
            let (p, w) = honest(n, lanes, k, chunks, (n * 10 + lanes) as u64);
            verify(&p, &prove(&p, &w))
                .unwrap_or_else(|e| panic!("n {n} L {lanes} k {k}/{chunks}: {e}"));
        }
    }
}

/// Seven entries in chunks of three through the public prover (OS salts) and verifier.
#[test]
fn three_chunk_tally_verifies_its_sum_only() {
    let t = Tally::new(77, EID, 7, 3);
    let proof = TallyProver::new(t.params.clone())
        .prove(WARDEN, &DIGEST, &t.entries, &t.keys, &t.sum)
        .unwrap();
    assert_eq!(t.blob(&proof).len(), 3);
    t.verify(&proof).unwrap();
    let mut other = t.sum.clone();
    other[1] = (other[1] + 1) % P;
    let v = TallyVerifier::new(t.params.clone());
    assert!(stark_err(
        v.verify(WARDEN, &DIGEST, &t.entries, &other, &proof)
    ));
    assert!(stark_err(
        v.verify(WARDEN, &[0; 32], &t.entries, &t.sum, &proof)
    ));
    assert!(
        v.verify(WARDEN + 1, &DIGEST, &t.entries, &t.sum, &proof)
            .is_err()
    );
    let p = TallyProver::new(t.params.clone());
    assert!(matches!(
        p.prove(WARDEN, &DIGEST, &t.entries, &t.keys, &other),
        Err(TallyError::Relation(RelationError::Reveal))
    ));
}

#[test]
fn wire_is_strict() {
    let t = Tally::new(3, EID, 2, 3);
    let proof = t.prove();
    assert_eq!(proof[0], TALLY_PROOF_VERSION);
    // The ballot version and the reserved tally byte.
    for version in [circuit::wire::PROOF_VERSION, 0x53] {
        let mut other = proof.clone();
        other[0] = version;
        assert!(matches!(t.verify(&other), Err(TallyError::Wire(_))));
    }
    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(matches!(t.verify(&trailing), Err(TallyError::Wire(_))));
    let mut big = proof.clone();
    big.resize(MAX_CHUNK_PROOF_BYTES + 100, 0);
    assert!(matches!(
        t.verify(&big),
        Err(TallyError::Wire("over the size cap"))
    ));
}

/// Truncations and byte flips of a valid proof are refused, and never by a panic.
#[test]
fn mutated_proofs_never_panic() {
    let t = Tally::new(4, EID, 2, 3);
    let proof = t.prove();
    t.verify(&proof).unwrap();
    let refused = |bytes: &[u8], what: &str| match t.verify(bytes) {
        Ok(()) => panic!("{what}: accepted"),
        Err(TallyError::Panic) => panic!("{what}: panicked"),
        Err(_) => {}
    };
    let n = proof.len();
    for cut in [0, 1, 2, 40, n / 2, n - 8, n - 1] {
        refused(&proof[..cut], &format!("cut at {cut}"));
    }
    let mut rng = StdRng::seed_from_u64(0x5eed);
    for i in 0..200 {
        let mut bytes = proof.clone();
        let pos = rng.random_range(0..n);
        bytes[pos] ^= rng.random_range(1..=255u8);
        refused(&bytes, &format!("flip {i} at {pos}"));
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
        let st = Statement::new(&p, CHUNK_CAPACITY).unwrap();
        let pd = st.setup().unwrap();
        let mut traces = st.traces(&chunk_inputs(&p, &w));
        let proof = st.prove(&pd, &mut traces).unwrap();
        (0..2)
            .map(|i| {
                let published = proof.lookup_terminals[i].as_ref().map(|t| t.0);
                let own = unmasked_terminal(&st.tables, i, &traces, &st.pvs, &proof, &pd.common);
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

/// Every measured chunk size up to capacity keeps 100 conjectured bits under the tally profile.
#[test]
fn security_bits_of_measured_chunks() {
    let (p, _) = middle(5);
    for n in [1usize, 64, 128, 256, 512, CHUNK_CAPACITY] {
        let q = ChunkPublic {
            ballots: vec![p.ballots[0].clone(); n],
            ..p.clone()
        };
        let st = Statement::new(&q, CHUNK_CAPACITY).unwrap();
        let b = crate::security::bits(&st);
        eprintln!(
            "{} n={n} heights {:?}: {b}",
            circuit::config::PROFILE,
            st.heights
        );
        assert!(b.conjectured >= 100.0, "n {n}: {b}");
    }
}

// --- chunking is derived, not chosen ---

#[test]
fn neg_chunk_over_cap() {
    let (p, _) = honest(4, 2, 0, 1, 40);
    assert!(matches!(
        Statement::new(&p, 3),
        Err(TallyError::Relation(RelationError::Shape))
    ));
    // A prover chunking six entries by four, against a verifier deriving chunks of three.
    let t = Tally::new(41, EID, 6, 3);
    let wide = Tally {
        params: TallyParams::with_capacity(EID, 2, 4),
        ..Tally::new(41, EID, 6, 4)
    };
    let proof = wide.prove();
    wide.verify(&proof).unwrap();
    assert_eq!(t.chunks(), wide.chunks());
    assert!(stark_err(t.verify(&proof)));
}

#[test]
fn neg_chunk_count_not_derived() {
    let t = Tally::new(42, EID, 7, 3);
    let proof = t.prove();
    // Chunks of two give four proofs where the verifier derives three.
    let narrow = Tally::new(42, EID, 7, 2);
    assert!(chain_err(t.verify(&narrow.prove())));
    let blob = t.blob(&proof);
    let mut extra = blob.clone();
    extra.insert(1, blob[1].clone());
    let mut fewer = blob.clone();
    fewer.remove(1);
    for b in [extra, fewer, vec![]] {
        assert!(chain_err(t.verify(&encode_blob(&b).unwrap())));
    }
}

/// Only the last chunk reveals: a middle chunk without `C_{k+1}`, or a last one with it.
#[test]
fn neg_middle_reveals_or_last_commits() {
    let t = Tally::new(43, EID, 7, 3);
    let blob = t.blob(&t.prove());
    let mut a = blob.clone();
    a[1].0 = None;
    let mut b = blob.clone();
    b[2].0 = Some([7; 32]);
    for x in [a, b] {
        assert!(chain_err(t.verify(&encode_blob(&x).unwrap())));
    }
}

/// Chunk proofs swapped between positions 1 and 2, with or without their commitments.
#[test]
fn neg_chunk_proof_reordered() {
    let t = Tally::new(44, EID, 10, 3);
    let blob = t.blob(&t.prove());
    let mut proofs = blob.clone();
    proofs[1].1 = blob[2].1.clone();
    proofs[2].1 = blob[1].1.clone();
    let mut both = blob.clone();
    both.swap(1, 2);
    for x in [proofs, both] {
        assert!(stark_err(t.verify(&encode_blob(&x).unwrap())));
    }
}

/// Chunk 1 of the same entries proved under another eid spliced in.
#[test]
fn neg_chunk_spliced_from_another_context() {
    let t = Tally::new(45, EID, 7, 3);
    let other = Tally::new(45, [0xE2; 32], 7, 3);
    let theirs = other.prove();
    other.verify(&theirs).unwrap();
    let mut blob = t.blob(&t.prove());
    blob[1] = other.blob(&theirs)[1].clone();
    assert!(stark_err(t.verify(&encode_blob(&blob).unwrap())));
}

/// Chunk 1 restarted from another subtotal: valid alone, refused in the tally.
#[test]
fn neg_chain_broken() {
    let t = Tally::new(46, EID, 7, 3);
    let mut parts = plan(&EID, WARDEN, 2, &DIGEST, &t.entries, &t.keys, 3, &salts(2)).unwrap();
    let (mut p, mut w) = parts.swap_remove(1);
    w.s_in = add(&w.s_in, &[1, 0]);
    p.c_in = Some(commit(WARDEN, &p.t, 1, &w.s_in, &w.r_in));
    reclaim(&mut p, &mut w);
    let bytes = prove_chunk(&p, &w, 3).unwrap();
    verify_chunk(&p, &bytes, 3).unwrap();
    let mut blob = t.blob(&t.prove());
    blob[1].1 = bytes;
    assert!(stark_err(t.verify(&encode_blob(&blob).unwrap())));
}

#[test]
fn neg_empty_oversized_or_non_canonical_inputs() {
    let t = Tally::new(47, EID, 4, 3);
    let proof = t.prove();
    let v = TallyVerifier::new(t.params.clone());
    let shape = |r| matches!(r, Err(TallyError::Relation(RelationError::Shape)));
    let enc = |r| matches!(r, Err(TallyError::Relation(RelationError::Encoding)));
    assert!(shape(v.verify(WARDEN, &DIGEST, &[], &t.sum, &proof)));
    assert!(shape(v.verify(0, &DIGEST, &t.entries, &t.sum, &proof)));
    // The revealed sum as `S + p`: the same field element, not its canonical encoding.
    let mut sum_p = t.sum.clone();
    assert!(sum_p[0] < u64::MAX - P);
    sum_p[0] += P;
    assert!(enc(v.verify(WARDEN, &DIGEST, &t.entries, &sum_p, &proof)));
    // A non-canonical `e` in the verifier's own entries.
    let mut entries = t.entries.clone();
    entries[1].e[0] = P;
    assert!(enc(v.verify(WARDEN, &DIGEST, &entries, &t.sum, &proof)));
    let p = TallyProver::new(t.params.clone());
    assert!(enc(p
        .prove(WARDEN, &DIGEST, &entries, &t.keys, &t.sum)
        .map(|_| ())));
    assert!(enc(p
        .prove(WARDEN, &DIGEST, &t.entries, &t.keys, &sum_p)
        .map(|_| ())));
    // A chunk count whose length prefix overflows, and a blob over its derived size cap.
    let mut huge = vec![TALLY_PROOF_VERSION];
    huge.extend_from_slice(&[0xFF; 10]);
    assert!(matches!(t.verify(&huge), Err(TallyError::Postcard(_))));
    let over = vec![TALLY_PROOF_VERSION; 2 * (MAX_CHUNK_PROOF_BYTES + 64) + 17];
    assert!(matches!(
        t.verify(&over),
        Err(TallyError::Wire("over the size cap"))
    ));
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
    assert_rejected(|| verify(&q, &bytes), "");
}

/// The prover keeps the honest `acc` (and `C_out`) but proves against changed `e`.
fn e_changed() -> (ChunkPublic, Vec<RowMajorMatrix<Val>>) {
    let (p, w) = middle(13);
    let traces = Statement::new(&p, CHUNK_CAPACITY)
        .unwrap()
        .traces(&chunk_inputs(&p, &w));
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
    verify(&d, &bytes).unwrap();
    let mut q = p.clone();
    q.end = d.end.clone();
    assert!(matches!(verify(&q, &bytes), Err(TallyError::Stark(_))));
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
    assert_rejected(|| verify(&q, &bytes), "");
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
    let st = Statement::new(&p, CHUNK_CAPACITY).unwrap();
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
    assert_rejected(|| verify(&q, &bytes), "");
}

/// Every block hashes warden 5's index while the public index is 4 (ballots made for 5).
fn other_index() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (entries, keys) = ballots(18, WARDEN + 1, 2, 9);
    let mut parts = plan(&EID, WARDEN + 1, 2, &DIGEST, &entries, &keys, 3, &salts(2)).unwrap();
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
    let st = Statement::new(&p, CHUNK_CAPACITY).unwrap();
    let mut traces = st.traces(&chunk_inputs(&p, &w));
    let l = st.tally().layout();
    // Capacity output lane 20 of ballot 1: no other constraint reads it.
    let at = 2 * traces[0].width + l.out + 4 * 20;
    traces[0].values[at] += Val::ONE;
    assert_rejected(|| run_traces(&p, traces, &p), "Lookup");
}

// --- boundaries: TAL-CIN, TAL-OPEN, TAL-CANON, TAL-COUT, TAL-REVEAL ---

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
    assert_rejected(|| verify(&q, &bytes), "");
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
    assert_rejected(|| verify(&q, &bytes), "");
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

/// `C_k` hashes lane 0 of `S_k` as `S + p`; row 0 opens it to the same field element.
fn s_in_plus_p() -> (ChunkPublic, Vec<[u64; 25]>) {
    let (mut p, mut w) = middle(28);
    assert!(w.s_in[0] < u64::MAX - P);
    w.s_in[0] += P;
    p.c_in = Some(commit(WARDEN, &p.t, p.k, &w.s_in, &w.r_in));
    (p.clone(), chunk_inputs(&p, &w))
}

#[test]
fn neg_tal_canon_s_in_plus_p() {
    let (p, inputs) = s_in_plus_p();
    assert_rejected(|| run(&p, &inputs, &p), "OodEvaluationMismatch");
}

#[test]
fn kill_tal_canon_s_in_plus_p_verifies() {
    let (p, inputs) = s_in_plus_p();
    with_disabled(&[TAL_CANON], || run(&p, &inputs, &p)).unwrap();
}

/// T_tally reads mask limb 0 of ballot 1 one higher than T_keccak outputs, with `acc` and
/// `C_{k+1}` following it: only the bus sees it.
#[test]
fn neg_tal_recv_mask_limb_forged() {
    let (mut p, mut w) = middle(29);
    w.s_out = add(&w.s_out, &[P - 1, 0]);
    p.end = ChunkEnd::Commit(commit(WARDEN, &p.t, p.k + 1, &w.s_out, &w.r_out));
    let st = Statement::new(&p, CHUNK_CAPACITY).unwrap();
    let mut traces = st.traces(&chunk_inputs(&p, &w));
    let l = st.tally().layout();
    let width = traces[0].width;
    // Mask field 0 starts at output lane 4; a one in its lowest limb lowers acc by one.
    let at = 2 * width + l.out + 16;
    let limb = traces[0].values[at];
    assert_ne!(limb, Val::from_u64(0xFFFF));
    traces[0].values[at] = limb + Val::ONE;
    let height = traces[0].values.len() / width;
    for r in 3..height {
        traces[0].values[r * width + l.acc] -= Val::ONE;
    }
    assert_rejected(|| run_traces(&p, traces, &p), "Lookup");
}

/// The prover refuses cheats natively before building traces.
#[test]
fn prover_checks_the_relation() {
    let (p, w) = middle(27);
    let mut w2 = w.clone();
    w2.keys[0][0] ^= 1;
    assert!(matches!(
        prove_chunk(&p, &w2, 3),
        Err(TallyError::Relation(RelationError::H(0)))
    ));
    let q = other_c_out(&p);
    assert!(matches!(
        prove_chunk(&q, &w, 3),
        Err(TallyError::Relation(RelationError::COut))
    ));
    let (p, mut w) = honest(3, 2, 0, 3, 28);
    w.s_in[0] = 1;
    assert!(matches!(
        prove_chunk(&p, &w, 3),
        Err(TallyError::Relation(RelationError::ZeroStart))
    ));
    let t = Tally::new(48, EID, 4, 3);
    let mut keys = t.keys.clone();
    keys[2][5] ^= 1;
    let r = TallyProver::new(t.params.clone()).prove(WARDEN, &DIGEST, &t.entries, &keys, &t.sum);
    assert!(matches!(r, Err(TallyError::Relation(_))));
}

/// The policy's census cap keeps the largest tally proof the decoder accepts, every chunk proof
/// at its cap, within the protocol's `MAX_TALLY_PROOF_BYTES`; one chunk more would not fit.
#[test]
fn max_tally_census_fits_the_protocol_cap() {
    use ballot::params::MAX_TALLY_CENSUS;
    use wardens_protocol::wire::MAX_TALLY_PROOF_BYTES;
    let m = (MAX_TALLY_CENSUS as usize).div_ceil(CHUNK_CAPACITY);
    assert_eq!(m, 536);
    assert!(max_blob_bytes(m).unwrap() <= MAX_TALLY_PROOF_BYTES);
    assert!(max_blob_bytes(m + 1).unwrap() > MAX_TALLY_PROOF_BYTES);
    assert_eq!(
        max_blob_bytes(2),
        Some(2 * (MAX_CHUNK_PROOF_BYTES + 64) + 16)
    );
}

/// An honest worst-shape chunk (L = 6, 680 entries, both ends committed, warden 16) keeps 25 %
/// headroom under `MAX_CHUNK_PROOF_BYTES`, so proof growth fails here before it fails a tally.
#[test]
#[ignore = "a full chunk: about 12 GB and 25 s on one thread; CI runs it alone"]
fn worst_chunk_proof_fits_the_cap() {
    let (warden, lanes, n) = (16, 6, CHUNK_CAPACITY);
    let mut rng = StdRng::seed_from_u64(0x680);
    let ballots = random_ballots(&mut rng, warden, lanes, 3 * n);
    let entries: Vec<BallotPublic> = ballots.iter().map(|b| b.public.clone()).collect();
    let keys: Vec<[u8; 32]> = ballots.iter().map(|b| b.key).collect();
    let digest = set_digest(lanes, &entries);
    let salts = [[1; 32], [2; 32]];
    let chunks = plan(&EID, warden, lanes, &digest, &entries, &keys, n, &salts).unwrap();
    let (p, w) = &chunks[1];
    assert!(p.c_in.is_some() && matches!(p.end, ChunkEnd::Commit(_)));
    let proof = prove_chunk(p, w, CHUNK_CAPACITY).unwrap();
    verify_chunk(p, &proof, CHUNK_CAPACITY).unwrap();
    assert!(
        proof.len() * 5 / 4 <= MAX_CHUNK_PROOF_BYTES,
        "{} bytes leave less than 25 % headroom",
        proof.len()
    );
}
