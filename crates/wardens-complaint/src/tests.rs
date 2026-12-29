//! Complaints through the public API, ml-kem differentials in the circuit, zero knowledge, and a
//! negative test per cheat; each `kill_*` turns off the groups that reject a cheat and shows the
//! cheat then verifies. Run in release: debug builds check constraints in the prover and panic.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, OnceLock};

use p3_air::symbolic::AirLayout;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::InteractionSymbolicBuilder;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use wardens_ballot::keccak_ref::keccak_f1600;
use wardens_circuit::blind::{BLIND_RING, unmasked_terminal};
use wardens_circuit::config::MIN_TABLE_HEIGHT;
use wardens_circuit::stark::StarkError;
use wardens_crypto::{KemDecapsKey, KemSeed};
use zeroize::Zeroizing;

use crate::Val;
use crate::cpoly::*;
use crate::groups::with_disabled;
use crate::hash::*;
use crate::keccak::*;
use crate::native::tests::{differential_ciphertexts, encaps, keypair};
use crate::native::*;
use crate::proof::*;
use wardens_circuit::config::FriProfile;

const INDEX: u8 = 2;
const CTX: [u8; 32] = [0xC7; 32];
const MIX: [u8; 32] = [0x4D; 32];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A valid ciphertext: a seed claim.
    Honest,
    /// 1088 random bytes as the ciphertext: a malformed claim.
    Garbage,
}

struct Fx {
    seed: KemSeed,
    sk: SecretKey,
    p: Public,
    /// The voter's `K`.
    key: [u8; 32],
}

fn fx_with(seed: u8, kind: Kind) -> Fx {
    let (seed_k, pk) = keypair(seed);
    let sk = SecretKey::from_seed(&seed_k, &pk).unwrap();
    let mut rng = StdRng::seed_from_u64(seed.into());
    let mut m = [0u8; 32];
    rng.fill_bytes(&mut m);
    let (mut ct, key) = encaps(&pk, &m);
    let claim = match kind {
        Kind::Honest => Claim::Seed(stream_seed(&key, &CTX, INDEX)),
        Kind::Garbage => {
            rng.fill_bytes(&mut ct);
            Claim::Malformed
        }
    };
    let p = Public::new(&pk.ek, &ct, INDEX, &CTX, &claim).unwrap();
    Fx {
        seed: seed_k,
        sk,
        p,
        key,
    }
}

fn fx(kind: Kind) -> Fx {
    fx_with(21, kind)
}

impl Fx {
    fn witness(&self) -> Witness {
        Witness::new(&self.p, self.sk.clone())
    }

    fn values(&self) -> (Box<CpolyValues>, HashValues) {
        self.witness().values(&self.p)
    }

    fn prove(&self) -> Result<(Claim, Vec<u8>), ComplaintError> {
        let p = &self.p;
        prove_complaint(&self.seed, &p.pk.ek, &p.ct.bytes, p.index, &p.ctx)
    }
}

/// `p` with `claim`.
fn with_claim(p: &Public, claim: Claim) -> Public {
    Public { claim, ..p.clone() }
}

/// `X[0..32]` of the stream row of `hv`.
fn stream_out(hv: &HashValues) -> [u8; 32] {
    let mut st = hv.inputs[ROW_STREAM];
    keccak_f1600(&mut st);
    let bytes: Vec<u8> = st.iter().flat_map(|l| l.to_le_bytes()).collect();
    bytes[..32].try_into().unwrap()
}

/// The claim the values support: the seed their stream row outputs if `eqC`, else malformed. A
/// cheat proves this claim, so only the group it targets can reject it.
fn fit(p: &Public, cv: &CpolyValues, hv: &HashValues) -> Public {
    let claim = if cv.eqc {
        Claim::Seed(stream_out(hv))
    } else {
        Claim::Malformed
    };
    with_claim(p, claim)
}

fn traces(p: &Public, cv: &CpolyValues, hv: &HashValues) -> Vec<RowMajorMatrix<Val>> {
    Statement::new(p).unwrap().traces(cv, hv)
}

/// Proves `traces` against `prover`'s statement, no native checks; verifies against `verifier`.
fn run_traces(
    prover: &Public,
    mut traces: Vec<RowMajorMatrix<Val>>,
    verifier: &Public,
) -> Result<(), ComplaintError> {
    let st = Statement::new(prover)?;
    let pd = st.setup()?;
    let bytes = encode_proof(&st.prove(&pd, &mut traces, &MIX)?)?;
    verify_public(verifier, &bytes)
}

fn run(p: &Public, cv: &CpolyValues, hv: &HashValues) -> Result<(), ComplaintError> {
    run_traces(p, traces(p, cv, hv), p)
}

/// `run` under the claim the values support.
fn run_fit(p: &Public, cv: &CpolyValues, hv: &HashValues) -> Result<(), ComplaintError> {
    run(&fit(p, cv, hv), cv, hv)
}

/// Release: the verifier rejects with `want` in its error. Debug: the prover may panic first.
fn assert_rejected(f: impl FnOnce() -> Result<(), ComplaintError>, want: &str) {
    match catch_unwind(AssertUnwindSafe(f)) {
        Err(_) if cfg!(debug_assertions) => {}
        Err(_) => panic!("prover panicked in a release build"),
        Ok(Err(ComplaintError::Stark(StarkError::Verify(e)))) => {
            assert!(e.contains(want), "rejected for {e}")
        }
        Ok(other) => panic!("cheat not rejected: {other:?}"),
    }
}

const OOD: &str = "OodEvaluationMismatch";

/// The cheat verifies once `groups` are off: they are what rejects it.
fn kill(groups: &[&'static str], f: impl FnOnce() -> Result<(), ComplaintError>) {
    with_disabled(groups, f).unwrap();
}

fn cp_cell(t: &mut RowMajorMatrix<Val>, m: usize, c: usize) -> &mut Val {
    let w = t.width;
    &mut t.values[(N - 1 - m) * w + c]
}

/// Puts the field value `v` in the first cell of an `n`-bit group and zeroes the rest: the sum
/// is `v`, but the cells are not Boolean.
fn set_free(t: &mut RowMajorMatrix<Val>, m: usize, start: usize, n: usize, v: Val) {
    *cp_cell(t, m, start) = v;
    for i in 1..n {
        *cp_cell(t, m, start + i) = Val::ZERO;
    }
}

fn qinv() -> Val {
    Val::from_i64(Q).inverse()
}

/// The Encrypt PRF rows' outputs become T_cpoly's noise; the re-encryption follows `inputs`.
fn sync(p: &Public, cv: &mut CpolyValues, inputs: Vec<[u64; 25]>) -> HashValues {
    for n in 0..PRF_CALLS {
        let mut st = inputs[ROW_G + 1 + n];
        keccak_f1600(&mut st);
        let bytes: Vec<u8> = st.iter().flat_map(|l| l.to_le_bytes()).collect();
        cv.prf[n].copy_from_slice(&bytes[..PRF_LEN]);
        cv.noise[n] = cbd2(&cv.prf[n]);
    }
    cv.enc_part(&p.pk, &p.ct);
    HashValues {
        inputs: Zeroizing::new(inputs),
    }
}

/// The rows of warden `f` absorbing `m`, `r'`, `K'`.
fn inputs_for(f: &Fx, m: &[u8; 32], r: &[u8; 32], k: &[u8; 32]) -> Vec<[u64; 25]> {
    let sigma = g_keygen(&f.sk.d).1;
    let abs = Absorbed {
        d: &f.sk.d,
        sigma: &sigma,
        m,
        r,
        k,
    };
    perm_inputs(&f.p.hash_air(), &abs).to_vec()
}

/// G absorbs `m2` instead of `cv`'s bits; everything after G follows it.
fn regen(f: &Fx, cv: &mut CpolyValues, m2: &[u8; 32]) -> HashValues {
    let (kp, rp) = g(m2, &f.p.pk.h_ek);
    sync(&f.p, cv, inputs_for(f, m2, &rp, &kp))
}

/// The honest rows with G's input replaced by `edit` of it; the PRF and stream rows absorb the
/// `r'` and `K'` of the new G output.
fn regen_from_g(
    f: &Fx,
    cv: &mut CpolyValues,
    m: &[u8; 32],
    edit: impl FnOnce(&mut [u64; 25]),
) -> HashValues {
    let (kp, rp) = g(m, &f.p.pk.h_ek);
    let mut g_in = inputs_for(f, m, &rp, &kp)[ROW_G];
    edit(&mut g_in);
    let mut out = g_in;
    keccak_f1600(&mut out);
    let bytes: Vec<u8> = out.iter().flat_map(|l| l.to_le_bytes()).collect();
    let (kp, rp): ([u8; 32], [u8; 32]) = (
        bytes[..32].try_into().unwrap(),
        bytes[32..64].try_into().unwrap(),
    );
    let mut inputs = inputs_for(f, m, &rp, &kp);
    inputs[ROW_G] = g_in;
    sync(&f.p, cv, inputs)
}

fn set_limb(st: &mut [u64; 25], j: usize, v: u64) {
    let sh = 16 * (j % 4);
    st[j / 4] = (st[j / 4] & !(0xFFFF << sh)) | (v << sh);
}

// --- complaints through the public API ---

/// An honest ciphertext: the claim is the seed of the voter's `K`, the one `wardens_crypto`
/// derives from ml-kem's Decaps, and the proof verifies for that claim only.
#[test]
fn seed_claim_reveals_the_seed_of_the_decapsulated_key() {
    let f = fx(Kind::Honest);
    let (cv, _) = f.values();
    assert!(cv.eqc && cv.in_range());
    let (claim, proof) = f.prove().unwrap();
    let wct = wardens_crypto::Ciphertext::from_slice(&f.p.ct.bytes).unwrap();
    let key = KemDecapsKey::from_seed(&f.seed).decaps(&wct);
    let want = wardens_crypto::lattice_seed(&key, &CTX, INDEX);
    assert_eq!(key.as_bytes(), &f.key);
    assert_eq!(claim, Claim::Seed(*want));
    let p = &f.p;
    let v = |c: &Claim| verify_complaint(&p.pk.ek, &p.ct.bytes, INDEX, &CTX, c, &proof);
    v(&claim).unwrap();
    let mut other = *want;
    other[0] ^= 1;
    assert!(v(&Claim::Seed(other)).is_err(), "another seed");
    assert!(v(&Claim::Malformed).is_err(), "claimed malformed");
}

/// A garbage ciphertext: a malformed claim, which no seed claim (the fallback key's included)
/// can reuse.
#[test]
fn garbage_ciphertext_is_a_malformed_claim() {
    let f = fx(Kind::Garbage);
    let (cv, _) = f.values();
    assert!(!cv.eqc && cv.in_range());
    let (claim, proof) = f.prove().unwrap();
    assert_eq!(claim, Claim::Malformed);
    let p = &f.p;
    let v = |c: &Claim| verify_complaint(&p.pk.ek, &p.ct.bytes, INDEX, &CTX, c, &proof);
    v(&claim).unwrap();
    let wct = wardens_crypto::Ciphertext::from_slice(&p.ct.bytes).unwrap();
    let fallback = KemDecapsKey::from_seed(&f.seed).decaps(&wct);
    let fallback = wardens_crypto::lattice_seed(&fallback, &CTX, INDEX);
    assert!(v(&Claim::Seed(*fallback)).is_err(), "the fallback seed");
    assert!(v(&Claim::Seed([0; 32])).is_err(), "the zero seed");
}

/// Every other public input is another statement, whose transcript the proof does not match.
#[test]
fn statement_binds_seed_ctx_index_ct_key_and_claim() {
    let (p, proof) = proved();
    let Claim::Seed(seed) = p.claim else {
        panic!("a seed claim")
    };
    let (_, other_pk) = keypair(30);
    let mut seed2 = seed;
    seed2[31] ^= 1;
    let mut ct2 = p.ct.bytes.clone();
    ct2[100] ^= 1;
    let v = |ek: &[u8], ct: &[u8], i: u8, ctx: &[u8; 32], c: &Claim| {
        verify_complaint(ek, ct, i, ctx, c, proof)
    };
    let (ek, ct, claim) = (&p.pk.ek, &p.ct.bytes, &p.claim);
    v(ek, ct, INDEX, &CTX, claim).unwrap();
    for (what, r) in [
        ("seed", v(ek, ct, INDEX, &CTX, &Claim::Seed(seed2))),
        ("ctx", v(ek, ct, INDEX, &[1; 32], claim)),
        ("index", v(ek, ct, INDEX + 1, &CTX, claim)),
        ("ciphertext", v(ek, &ct2, INDEX, &CTX, claim)),
        ("key", v(&other_pk.ek, ct, INDEX, &CTX, claim)),
        ("claim", v(ek, ct, INDEX, &CTX, &Claim::Malformed)),
    ] {
        assert!(matches!(r, Err(ComplaintError::Stark(_))), "{what}: {r:?}");
    }
    assert!(matches!(
        v(ek, ct, 0, &CTX, claim),
        Err(ComplaintError::Index)
    ));
    let a = with_claim(p, Claim::Seed(seed2)).digest();
    let b = with_claim(p, Claim::Malformed).digest();
    assert!(a != p.digest() && b != p.digest() && a != b);
}

/// The differential ciphertexts: the trace's `eqC` and the G row's `K'` against ml-kem's Decaps.
#[test]
fn decaps_differential_in_the_circuit() {
    let (seed, pk) = keypair(22);
    let (_, other) = keypair(23);
    let sk = SecretKey::from_seed(&seed, &pk).unwrap();
    let dk = KemDecapsKey::from_seed(&seed);
    for (what, ct) in differential_ciphertexts(&pk, &other) {
        let p = Public::new(&pk.ek, &ct, INDEX, &CTX, &Claim::Malformed).unwrap();
        let (cv, hv) = Witness::new(&p, sk.clone()).values(&p);
        let t = traces(&p, &cv, &hv);
        let eqc = t[0].values[EQC] == Val::ONE;
        let g_row = &t[1].values[ROW_G * t[1].width..];
        let kp: Vec<u8> = (0..16)
            .flat_map(|j| (g_row[OUT + j].as_canonical_u64() as u16).to_le_bytes())
            .collect();
        let want = dk.decaps(&wardens_crypto::Ciphertext::from_slice(&ct).unwrap());
        assert_eq!(eqc, what == "valid", "{what}");
        assert_eq!(
            kp == want.as_bytes(),
            eqc,
            "{what}: K' is the Decaps key iff eqC"
        );
        assert!(cv.in_range(), "{what}");
    }
}

#[test]
fn tie_and_all_ff_ciphertexts_are_malformed_claims() {
    let (seed, pk) = keypair(22);
    let (_, other) = keypair(23);
    for (what, ct) in differential_ciphertexts(&pk, &other) {
        if what != "decompress ties" && what != "all 0xFF" {
            continue;
        }
        let (claim, proof) = prove_complaint(&seed, &pk.ek, &ct, INDEX, &CTX).unwrap();
        assert_eq!(claim, Claim::Malformed, "{what}");
        verify_complaint(&pk.ek, &ct, INDEX, &CTX, &claim, &proof).unwrap();
    }
}

#[test]
fn prove_refuses_another_key_index_0_or_a_bad_ciphertext() {
    let f = fx(Kind::Honest);
    let (other, _) = keypair(31);
    let p = &f.p;
    let r = prove_complaint(&other, &p.pk.ek, &p.ct.bytes, INDEX, &CTX);
    assert!(matches!(
        r,
        Err(ComplaintError::Native(NativeError::KeyMismatch))
    ));
    let r = prove_complaint(&f.seed, &p.pk.ek, &p.ct.bytes, 0, &CTX);
    assert!(matches!(r, Err(ComplaintError::Index)));
    let r = prove_complaint(&f.seed, &p.pk.ek, &p.ct.bytes[1..], INDEX, &CTX);
    assert!(matches!(r, Err(ComplaintError::Native(NativeError::Ct))));
}

// --- CP-CLAIM, CG-CLAIM: the claim against the flag and the stream ---

/// A seed claim about a garbage ciphertext with the seed of its `K'`: the stream matches, `eqC`
/// is 0, which only `CP-CLAIM` refuses.
fn seed_claim_without_reencryption() -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Garbage);
    let (cv, hv) = f.values();
    assert!(!cv.eqc);
    let p = with_claim(&f.p, Claim::Seed(stream_out(&hv)));
    (p, cv, hv)
}

#[test]
fn neg_cp_claim_seed_claim_without_reencryption() {
    let (p, cv, hv) = seed_claim_without_reencryption();
    assert_rejected(|| run(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cp_claim_seed_claim_without_reencryption_verifies() {
    let (p, cv, hv) = seed_claim_without_reencryption();
    kill(&[CP_CLAIM], || run(&p, &cv, &hv));
}

/// A malformed claim about an honest ciphertext (the censorship attempt): `eqC` is 1.
fn malformed_but_reencrypts() -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    assert!(cv.eqc);
    (with_claim(&f.p, Claim::Malformed), cv, hv)
}

#[test]
fn neg_cp_claim_malformed_but_reencrypts() {
    let (p, cv, hv) = malformed_but_reencrypts();
    assert_rejected(|| run(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cp_claim_malformed_but_reencrypts_verifies() {
    let (p, cv, hv) = malformed_but_reencrypts();
    kill(&[CP_CLAIM], || run(&p, &cv, &hv));
}

/// A seed claim about an honest ciphertext with one bit of the seed flipped.
fn wrong_seed() -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mut seed = stream_out(&hv);
    seed[3] ^= 1;
    (with_claim(&f.p, Claim::Seed(seed)), cv, hv)
}

#[test]
fn neg_cg_claim_wrong_seed() {
    let (p, cv, hv) = wrong_seed();
    assert_rejected(|| run(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cg_claim_wrong_seed_verifies() {
    let (p, cv, hv) = wrong_seed();
    kill(&[CG_CLAIM], || run(&p, &cv, &hv));
}

// --- wire, zero knowledge, soundness bits ---

/// One proved seed claim, shared.
fn proved() -> &'static (Public, Vec<u8>) {
    static P: OnceLock<(Public, Vec<u8>)> = OnceLock::new();
    P.get_or_init(|| {
        let f = fx(Kind::Honest);
        let (claim, proof) = f.prove().unwrap();
        assert_eq!(claim, f.p.claim);
        (f.p.clone(), proof)
    })
}

/// One proved malformed claim, shared.
fn proved_malformed() -> &'static (Public, Vec<u8>) {
    static P: OnceLock<(Public, Vec<u8>)> = OnceLock::new();
    P.get_or_init(|| {
        let f = fx(Kind::Garbage);
        let (claim, proof) = f.prove().unwrap();
        assert_eq!(claim, f.p.claim);
        (f.p.clone(), proof)
    })
}

/// `bytes` with the one-byte varint at `at` spelled in two bytes: postcard decodes it as before.
fn overlong(bytes: &[u8], at: usize) -> Vec<u8> {
    assert!(bytes[at] < 0x80, "a one-byte varint");
    let mut out = bytes[..at].to_vec();
    out.extend([bytes[at] | 0x80, 0x00]);
    out.extend_from_slice(&bytes[at + 1..]);
    out
}

/// One accepted byte string per proof: the last `degree_bits` (17 bytes before the end, ahead of
/// the two PoW witnesses) spelled overlong decodes the same and is refused.
#[test]
fn wire_is_canonical() {
    let (p, proof) = proved();
    let at = proof.len() - 18;
    let long = overlong(proof, at);
    let last = |b: &[u8]| {
        postcard::from_bytes::<p3_batch_stark::BatchProof<wardens_circuit::config::Config>>(&b[1..])
            .unwrap()
            .degree_bits
            .last()
            .copied()
    };
    assert_eq!(last(&long), last(proof));
    assert!(matches!(
        verify_public(p, &long),
        Err(ComplaintError::Wire("non-canonical encoding"))
    ));
}

/// A proof whose vectors would decode to more memory than the bound allows (one empty-vector
/// slot per two bytes, filling the cap) is refused before they are built.
#[test]
fn wire_bounds_decode_memory() {
    let (p, proof) = proved();
    let mut crafted = decode_proof(proof).unwrap();
    crafted.opening_proof.1.input_openings[0]
        .opened_values
        .clear();
    let base = encode_proof(&crafted).unwrap().len();
    let n = (MAX_COMPLAINT_PROOF_BYTES - base - 4) / 2;
    crafted.opening_proof.1.input_openings[0].opened_values = vec![vec![vec![]]; n];
    let bytes = encode_proof(&crafted).unwrap();
    assert!(bytes.len() > MAX_COMPLAINT_PROOF_BYTES - 8);
    assert!(matches!(
        decode_proof(&bytes),
        Err(ComplaintError::Wire("over the decode memory bound"))
    ));
    assert!(verify_public(p, &bytes).is_err());
}

#[test]
fn wire_is_strict() {
    let (p, proof) = proved();
    assert_eq!(proof[0], COMPLAINT_PROOF_VERSION);
    verify_public(p, proof).unwrap();
    // The ballot versions, the reserved complaint bytes and the legacy complaint version.
    use wardens_circuit::wire::{LEGACY_PROOF_VERSIONS, PROOF_VERSION};
    let [c5, c7] = LEGACY_COMPLAINT_PROOF_VERSIONS;
    let [b5, b6] = LEGACY_PROOF_VERSIONS;
    for version in [PROOF_VERSION, b5, b6, 0x16, 0x63, 0x64, 0xC4, c5, c7] {
        let mut other = proof.clone();
        other[0] = version;
        assert!(matches!(
            verify_public(p, &other),
            Err(ComplaintError::Wire(_))
        ));
    }
    let mut trailing = proof.clone();
    trailing.push(0);
    assert!(matches!(
        verify_public(p, &trailing),
        Err(ComplaintError::Wire("trailing bytes"))
    ));
    let mut big = proof.clone();
    big.resize(MAX_COMPLAINT_PROOF_BYTES + 1, 0);
    assert!(matches!(
        verify_public(p, &big),
        Err(ComplaintError::Wire("over the size cap"))
    ));
}

/// Each commitment, of the batch and of every FRI round, re-encoded with half or twice the
/// profile's 32 cap digests (p3 reads only those it indexes) is refused by the decoder.
#[test]
fn a_commitment_with_extra_cap_digests_is_refused() {
    type Proof = p3_batch_stark::BatchProof<wardens_circuit::config::Config>;
    type Cap = p3_batch_stark::config::Commitment<wardens_circuit::config::Config>;
    let (p, proof) = proved();
    let honest = decode_proof(proof).unwrap();
    let rounds = honest.opening_proof.1.commit_phase_commits.len();
    let mut slots: Vec<fn(&mut Proof) -> &mut Cap> = vec![
        |p| &mut p.commitments.main,
        |p| &mut p.commitments.quotient_chunks,
        |p| p.commitments.random.as_mut().unwrap(),
    ];
    if honest.commitments.permutation.is_some() {
        slots.push(|p| p.commitments.permutation.as_mut().unwrap());
    }
    slots.extend((0..rounds).map(|k| -> fn(&mut Proof) -> &mut Cap {
        match k {
            0 => |p| &mut p.opening_proof.1.commit_phase_commits[0],
            _ => |p| p.opening_proof.1.commit_phase_commits.last_mut().unwrap(),
        }
    }));
    for (i, slot) in slots.iter().enumerate() {
        for len in [16, 64] {
            let mut padded = decode_proof(proof).unwrap();
            let cap = slot(&mut padded);
            let mut digests = cap.roots().to_vec();
            digests.resize(len, [7u8; 32]);
            *cap = Cap::new(digests);
            let bytes = encode_proof(&padded).unwrap();
            assert!(
                matches!(
                    decode_proof(&bytes),
                    Err(ComplaintError::Wire(
                        "a commitment is not the profile's cap"
                    ))
                ),
                "slot {i}, {len} digests"
            );
            assert!(verify_public(p, &bytes).is_err());
        }
    }
}

/// A valid proof relabelled with a reserved complaint version, `0x64` or `0xC4` (batch PoW 1), or
/// with the legacy `0xC5`, which only a `0xC5`-suite election takes, refusing its 32-digest caps.
#[test]
fn old_complaint_proof_version_is_refused() {
    let (p, proof) = proved();
    for v in [0x64, 0xC4]
        .into_iter()
        .chain(LEGACY_COMPLAINT_PROOF_VERSIONS)
    {
        let mut old = proof.clone();
        old[0] = v;
        assert!(matches!(
            verify_complaint(&p.pk.ek, &p.ct.bytes, p.index, &p.ctx, &p.claim, &old),
            Err(ComplaintError::Wire("unsupported version"))
        ));
    }
    let mut old = proof.clone();
    old[0] = LEGACY_COMPLAINT_PROOF_VERSIONS[0];
    let suite = wardens_ballot::params::LEGACY_PROOF_SUITES[1];
    let (ek, ct) = (&p.pk.ek, &p.ct.bytes);
    let res = verify_complaint_of_suite(suite, ek, ct, p.index, &p.ctx, &p.claim, &old);
    assert!(
        matches!(
            res,
            Err(ComplaintError::Wire(
                "a commitment is not the profile's cap"
            ))
        ),
        "{res:?}"
    );
    // At `0xC7`, P64x4 with the same caps, the version is bound in the statement digest.
    old[0] = LEGACY_COMPLAINT_PROOF_VERSIONS[1];
    let suite = wardens_ballot::params::LEGACY_PROOF_SUITES[3];
    let res = verify_complaint_of_suite(suite, ek, ct, p.index, &p.ctx, &p.claim, &old);
    assert!(res.is_err(), "{res:?}");
}

/// The statement's claim bytes stay `0x01` and `0x02`, inside the statement digest, whatever the
/// outer tags of the wardens blob (`0x03`, `0x04`) are.
#[test]
fn statement_claim_bytes_are_pinned() {
    assert_eq!(Claim::Seed([7; 32]).tag(), 0x01);
    assert_eq!(Claim::Malformed.tag(), 0x02);
    assert_eq!(wardens_protocol::complaint::BLOB_SEED, 0x03);
    assert_eq!(wardens_protocol::complaint::BLOB_MALFORMED, 0x04);
}

/// The wardens blob cap is the proof cap plus the tag, the 1,088-byte ciphertext and the 32-byte
/// seed, so a largest proof fits a blob and nothing larger is stored.
#[test]
fn blob_cap_is_proof_cap_plus_claim() {
    assert_eq!(
        wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES,
        MAX_COMPLAINT_PROOF_BYTES + 1 + 1088 + 32
    );
    assert_eq!(wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES, 4_195_425);
    assert_eq!(
        wardens_protocol::wire::MAX_COMPLAINT_INNER_PROOF_BYTES,
        MAX_COMPLAINT_PROOF_BYTES
    );
    const {
        assert!(
            wardens_protocol::wire::MAX_COMPLAINT_PROOF_BYTES < wardens_protocol::wire::CHUNK_BYTES
        )
    };
}

/// Truncations and byte flips of a valid proof are refused, and never by a panic.
#[test]
fn mutated_proofs_never_panic() {
    let (p, proof) = proved();
    let v =
        |bytes: &[u8]| verify_complaint(&p.pk.ek, &p.ct.bytes, p.index, &p.ctx, &p.claim, bytes);
    let refused = |bytes: &[u8], what: &str| match v(bytes) {
        Ok(()) => panic!("{what}: accepted"),
        Err(ComplaintError::Panic) => panic!("{what}: panicked"),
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
fn two_proofs_of_one_complaint_differ() {
    let f = fx(Kind::Honest);
    let (a, b) = (f.prove().unwrap().1, f.prove().unwrap().1);
    assert_ne!(a, b);
    verify_public(&f.p, &a).unwrap();
    verify_public(&f.p, &b).unwrap();
}

/// Each table's published LogUp terminal differs from the one its own tuples give, which an
/// observer could recompute from a guessed witness; with the ring off they are equal.
#[test]
fn terminals_are_masked() {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let proved = || {
        let st = Statement::new(&f.p).unwrap();
        let pd = st.setup().unwrap();
        let mut t = st.traces(&cv, &hv);
        let proof = st.prove(&pd, &mut t, &MIX).unwrap();
        (0..3)
            .map(|i| {
                let published = proof.lookup_terminals[i].as_ref().map(|t| t.0);
                let public = st.profile.public_config();
                let own =
                    unmasked_terminal(&public, &st.tables, i, &t, &st.pvs, &proof, &pd.common);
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

/// The complaint profile is P32x4 at 36 queries and PoW 20 / 8 / 20: every commitment is a cap of
/// 32 digests, and the legacy profiles stay P16 at 45 queries, 14-bit batch PoW, cap 0 (`0xC5`)
/// and P64x4 at 30 queries and PoW 20 / 9 / 21 (`0xC7`).
#[test]
fn complaint_profile_is_p32x4() {
    let shape = |c: &ComplaintProfile| {
        let f = c.fri;
        let p = (
            f.log_blowup,
            f.max_log_arity,
            f.log_final_poly_len,
            f.num_queries,
        );
        (
            c.version,
            f.name,
            p,
            f.query_pow_bits,
            f.commit_pow_bits,
            c.batch_pow_bits,
        )
    };
    assert_eq!(
        (shape(&COMPLAINT), COMPLAINT.fri.cap_height),
        ((0xC6, "P32x4", (5, 2, 4, 36), 20, 8, 20), 5)
    );
    let legacy = LEGACY_COMPLAINTS.map(|c| (shape(&c), c.fri.cap_height));
    assert_eq!(
        legacy,
        [
            ((0xC5, "P16", (4, 1, 0, 45), 16, 0, 14), 0),
            ((0xC7, "P64x4", (6, 2, 4, 30), 20, 9, 21), 5)
        ]
    );
    let fri = public_config().profile();
    assert_eq!(fri, COMPLAINT.fri);
    let proof = decode_proof(&proved().1).unwrap();
    let (c, fri) = (&proof.commitments, &proof.opening_proof.1);
    let caps = [
        Some(&c.main),
        c.permutation.as_ref(),
        Some(&c.quotient_chunks),
    ];
    let caps = caps.into_iter().chain([c.random.as_ref()]).flatten();
    for cap in caps.chain(&fri.commit_phase_commits) {
        assert_eq!(cap.num_roots(), 32);
    }
    // One commit PoW per round; the shorter tables join the folding at rounds of their own.
    assert_eq!(
        fri.commit_pow_witnesses.len(),
        fri.commit_phase_commits.len()
    );
    assert_eq!(fri.commit_phase_commits.len(), 4);
}

/// The statements of every supported shape: a seed and a malformed claim, by the first and the
/// last warden index (`MAX_NU`). The index is an AIR constant, so all share one shape.
fn supported_statements() -> Vec<(String, Statement, Vec<p3_lookup::Lookups<Val>>)> {
    let max = wardens_protocol::params::MAX_NU;
    let mut out = Vec::new();
    for (what, kind) in [("seed", Kind::Honest), ("malformed", Kind::Garbage)] {
        let p = fx(kind).p;
        for index in [1, max] {
            let p = Public { index, ..p.clone() };
            let st = Statement::new(&p).unwrap();
            let lookups = st.setup().unwrap().common.lookups;
            assert_eq!(st.heights, [256, 128, 512], "{what} {index}");
            out.push((format!("{what}/i{index}"), st, lookups));
        }
    }
    out
}

/// At every supported shape the complaint profile keeps conjectured >= 100 bits and proven >= 100
/// under DKT26 and both BCHKS25 readings (weakest round), DKT26 equal to Plonky3's figure; a query
/// fewer, or a bit less PoW at any site, fails. The legacy `0xC5` profile clears DKT26 only, the
/// `0xC7` one all three.
#[test]
fn complaint_keeps_100_bits() {
    use wardens_circuit::config::fri_parameters_of;
    use wardens_circuit::security::{bounds, measured_instance_at};

    use crate::security::{MCAS, MIN_PROVEN_BITS, bits_with};
    let fewer = ComplaintProfile {
        fri: FriProfile {
            num_queries: COMPLAINT.fri.num_queries - 1,
            ..COMPLAINT.fri
        },
        ..COMPLAINT
    };
    let less_batch_pow = ComplaintProfile {
        batch_pow_bits: COMPLAINT.batch_pow_bits - 1,
        ..COMPLAINT
    };
    let fri = |query_pow_bits, commit_pow_bits| ComplaintProfile {
        fri: FriProfile {
            query_pow_bits,
            commit_pow_bits,
            ..COMPLAINT.fri
        },
        ..COMPLAINT
    };
    let (q, c) = (COMPLAINT.fri.query_pow_bits, COMPLAINT.fri.commit_pow_bits);
    // Each knob a bit lower fails somewhere: queries, query, commit and batch PoW.
    let short = [fewer, fri(q - 1, c), fri(q, c - 1), less_batch_pow];
    let mut fails = [false; 4];
    let mut worst = [(f64::MAX, f64::MAX); 3];
    for (label, st, lookups) in supported_statements() {
        let b = bits_with(&st, &lookups, &COMPLAINT);
        let legacy = bits_with(&st, &lookups, &LEGACY_COMPLAINTS[0]);
        eprintln!("{label}: {b}\n{label} legacy: {legacy}");
        assert!(b.meets_thresholds(), "{label}: {b}");
        let fri = fri_parameters_of(COMPLAINT.fri, (), COMPLAINT.batch_pow_bits);
        let lb = COMPLAINT.fri.log_blowup;
        let i = measured_instance_at(&st.tables, &st.heights, &lookups, lb);
        let (_, p3, ..) = bounds(&fri.security_regime(), &fri.grinding_sites(), &i);
        // Pinned: every batched column more lowers the batch term.
        assert_eq!(i.shape.num_batched_functions, 11_977, "{label}");
        assert!(
            (b.proven[0].weakest - p3).abs() < 1e-9,
            "{label}: DKT26 {p3}"
        );
        for (w, p) in worst.iter_mut().zip(&b.proven) {
            *w = (w.0.min(p.weakest), w.1.min(p.summed));
        }
        assert!(
            legacy.proven[0].weakest >= MIN_PROVEN_BITS,
            "{label}: {legacy}"
        );
        assert!(!legacy.meets_thresholds(), "{label}: {legacy}");
        let c7 = bits_with(&st, &lookups, &LEGACY_COMPLAINTS[1]);
        assert!(c7.meets_thresholds(), "{label} 0xC7: {c7}");
        for (f, p) in fails.iter_mut().zip(&short) {
            *f |= !bits_with(&st, &lookups, p).meets_thresholds();
        }
    }
    eprintln!(
        "worst proven {:?}: {:.2} / {:.2} / {:.2} (summed {:.2} / {:.2} / {:.2})",
        MCAS, worst[0].0, worst[1].0, worst[2].0, worst[0].1, worst[1].1, worst[2].1
    );
    assert_eq!(
        fails, [true; 4],
        "queries, query, commit and batch PoW a step lower"
    );
    // SPEC §11's figures, weakest round and union bound, under DKT26 and both BCHKS25 readings.
    let pinned = [(105.05, 103.05), (101.99, 100.69), (100.20, 97.94)];
    for (mca, (w, p)) in MCAS.iter().zip(worst.iter().zip(pinned)) {
        assert!(
            (w.0 - p.0).abs() < 0.01 && (w.1 - p.1).abs() < 0.01,
            "{mca:?}: {w:?}"
        );
    }
}

/// Zero knowledge at the profile's queries: every table is at least `2 · (queries + 2 · 2)` rows
/// (two opening points), and FRI reveals the final polynomial and `arity - 1` siblings per query
/// and round, at most the `2 · tallest` unknowns of the random codeword.
#[test]
fn hiding_budget_holds_for_both_profiles() {
    let st = Statement::new(&proved().0).unwrap();
    let tallest = *st.heights.iter().max().unwrap();
    for c in [COMPLAINT, LEGACY_COMPLAINTS[0], LEGACY_COMPLAINTS[1]] {
        let p = c.fri;
        assert!(
            2 * (p.num_queries + 2 * 2) <= MIN_TABLE_HEIGHT,
            "{}",
            p.name
        );
        assert!(st.heights.iter().all(|&h| h >= MIN_TABLE_HEIGHT));
        let bits = (2 * tallest).ilog2() as usize - p.log_final_poly_len;
        let per_query = (bits / p.max_log_arity) * ((1 << p.max_log_arity) - 1)
            + (1 << (bits % p.max_log_arity))
            - 1;
        let revealed = (1 << p.log_final_poly_len) + p.num_queries * per_query;
        assert!(revealed <= 2 * tallest, "{}: {revealed}", p.name);
    }
}

/// Both relations, Seed and Malformed (their only difference is the claim's constraints), from
/// the real AIRs, the setup's packed lookups and the deployed grinding: finite conjectured bits
/// `>= 100` and proven list-decoding bits `>= 100` under each accounting, the measured quotient
/// chunks are the ones a proof commits, and one FRI query fewer fails. Individual-proof classical
/// estimates only.
#[test]
fn security_report_meets_thresholds() {
    use crate::security::{MIN_CONJECTURED_BITS, MIN_PROVEN_BITS, bits, bits_with};
    for (what, (p, proof)) in [("seed", proved()), ("malformed", proved_malformed())] {
        let st = Statement::new(p).unwrap();
        let b = bits(&st).unwrap();
        eprintln!(
            "{} complaint {what}: {b}; heights {:?}",
            COMPLAINT.fri.name, st.heights
        );
        assert!(b.meets_thresholds(), "{what}: {b}");
        assert!(b.conjectured >= MIN_CONJECTURED_BITS && b.conjectured.is_finite());
        for p in b.proven {
            assert!(
                p.weakest >= MIN_PROVEN_BITS && p.weakest.is_finite(),
                "{what}: {b}"
            );
        }
        assert!(
            b.quotient_chunks <= 1 << COMPLAINT.fri.log_blowup,
            "{what}: {b}"
        );
        let committed = (decode_proof(proof).unwrap().opened_values.instances.iter())
            .map(|i| i.base_opened_values.quotient_chunks.len())
            .max();
        assert_eq!(committed, Some(b.quotient_chunks), "{what}");
        let lookups = st.setup().unwrap().common.lookups;
        let fewer = ComplaintProfile {
            fri: FriProfile {
                num_queries: COMPLAINT.fri.num_queries - 1,
                ..COMPLAINT.fri
            },
            ..COMPLAINT
        };
        let fewer = bits_with(&st, &lookups, &fewer);
        assert!(
            !fewer.meets_thresholds(),
            "{what}, one query fewer: {fewer}"
        );
    }
}

#[test]
fn constraint_degree_at_most_3() {
    let st = Statement::new(&proved().0).unwrap();
    // T_hash's highest are the CG-CLAIM and constant-limb selections, of degree 2.
    for (t, want) in st.tables[..2].iter().zip([3, 2]) {
        let sym = InteractionSymbolicBuilder::<Val, wardens_circuit::config::Challenge>::from_air(
            t,
            AirLayout::from_air::<Val>(t),
        );
        let max = sym
            .base_constraints()
            .iter()
            .map(|c| c.degree_multiple())
            .max();
        assert_eq!(max, Some(want));
    }
}

/// A table whose quotient outgrows `2^log_blowup` chunks would verify with no low-degree
/// guarantee (circuit `tests/quotient_rate.rs`).
#[test]
fn quotient_chunks_fit_the_fri_rate() {
    let proof = decode_proof(&proved().1).unwrap();
    for (i, inst) in proof.opened_values.instances.iter().enumerate() {
        let chunks = inst.base_opened_values.quotient_chunks.len();
        assert!(
            chunks <= 1 << COMPLAINT.fri.log_blowup,
            "table {i}: {chunks}"
        );
    }
}

// --- CG-RHO, CP-Q1, CP-KEY, CP-CBD: s, e from KeyGen(d), and t = A·s + e ---

/// The in-circuit KeyGen against ml-kem: the KeyGen G row outputs `ek`'s `ρ`, and the CBD of
/// the KeyGen PRF slots re-encodes ml-kem's `ek` from `from_seed((d, z))`.
#[test]
fn keygen_rows_match_ml_kem() {
    use ml_kem::kem::KeyExport;
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let t = traces(&f.p, &cv, &hv);
    let kg = &t[1].values[ROW_KG * t[1].width..];
    let out: Vec<u8> = (0..32)
        .flat_map(|j| (kg[OUT + j].as_canonical_u64() as u16).to_le_bytes())
        .collect();
    assert_eq!(&out[..32], &f.p.pk.rho[..]);
    assert_eq!(
        &out[32..],
        &g_keygen(&f.seed.as_bytes()[..32].try_into().unwrap()).1[..]
    );
    let (s, e): ([Poly; K], [Poly; K]) = (cv.s().try_into().unwrap(), cv.e().try_into().unwrap());
    let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem768>::from_seed(ml_kem::Seed::from(
        *f.seed.as_bytes(),
    ));
    let ek = ek_from(&f.p.pk.rho, &f.p.pk.a, &s, &e);
    assert_eq!(ek, dk.encapsulation_key().to_bytes().as_slice());
}

/// Warden `f`'s statement with `ek = ρ_f || NTT(A_f·s + e)` for `(s, e)` given and a fresh valid
/// ciphertext to it.
fn with_key(f: &Fx, s: &[Poly; K], e: &[Poly; K], sk: SecretKey) -> Fx {
    with_ek(f, ek_from(&f.p.pk.rho, &f.p.pk.a, s, e), sk)
}

/// Warden `f`'s seed and `sk` under `ek` and a fresh valid ciphertext to it, with its seed claim.
fn with_ek(f: &Fx, ek: Vec<u8>, sk: SecretKey) -> Fx {
    let pk = PublicKey::from_bytes(&ek).unwrap();
    let (ct, key) = encaps(&pk, &[3; 32]);
    let claim = Claim::Seed(stream_seed(&key, &CTX, INDEX));
    Fx {
        seed: KemSeed::from_bytes(f.seed.as_bytes()),
        sk,
        p: Public::new(&ek, &ct, INDEX, &CTX, &claim).unwrap(),
        key,
    }
}

/// Warden 24's `d` under an `ek` with warden 21's `ρ` and warden 24's `t`: everything holds but
/// KeyGen's `ρ` (wrong `d`).
#[test]
fn neg_cg_rho_wrong_d() {
    let (f, o) = (fx(Kind::Honest), fx_with(24, Kind::Honest));
    let c = with_key(&f, &o.sk.s, &o.sk.e, o.sk.clone());
    let (cv, hv) = c.values();
    assert!(cv.in_range());
    assert_rejected(|| run_fit(&c.p, &cv, &hv), OOD);
    kill(&[CG_RHO], || run_fit(&c.p, &cv, &hv));
}

/// Warden 21's `d` under an `ek` with its `ρ` but warden 24's `t` (ek from another `d`): only
/// the key identity fails.
fn t_not_from_d() -> Fx {
    let (f, o) = (fx(Kind::Honest), fx_with(24, Kind::Honest));
    with_key(&f, &o.sk.s, &o.sk.e, f.sk.clone())
}

#[test]
fn neg_cp_key_t_not_from_d() {
    let c = t_not_from_d();
    let (cv, hv) = c.values();
    assert_rejected(|| run_fit(&c.p, &cv, &hv), OOD);
    kill(&[CP_KEY], || run_fit(&c.p, &cv, &hv));
}

/// The same `t` hidden by key quotients solved in `F_p`: the warden's `s` with a `t` it did
/// not derive, which would let it decrypt otherwise than the voters encrypt.
fn free_q1() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let c = t_not_from_d();
    let (cv, hv) = c.values();
    let st = Statement::new(&c.p).unwrap();
    let mut t = st.traces(&cv, &hv);
    for i in 0..K {
        let mut x = cv.e()[i];
        for (aij, sj) in c.p.pk.a[i].iter().zip(cv.s()) {
            mul_add(&mut x, aij, sj);
        }
        for (m, (&xm, &tm)) in x.iter().zip(&c.p.pk.t[i]).enumerate() {
            let q1 = Val::from_i64(xm - tm) * qinv() + Val::from_i64(Q_OFFSET);
            set_free(&mut t[0], m, Q1B + i * QBITS, QBITS, q1);
        }
    }
    derive(st.cpoly(), &mut t[0]);
    (fit(&c.p, &cv, &hv), t)
}

#[test]
fn neg_cp_q1_free_quotient_hides_a_foreign_t() {
    let (p, t) = free_q1();
    assert_rejected(|| run_traces(&p, t, &p), OOD);
}

#[test]
fn kill_cp_q1_free_quotient_hides_a_foreign_t_verifies() {
    let (p, t) = free_q1();
    kill(&[CP_Q1], || run_traces(&p, t, &p));
}

#[test]
fn neg_cp_key_quotient_off_by_one() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    cv.q1[1][40] += 1;
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CP_KEY], || run_fit(&f.p, &cv, &hv));
}

/// Another warden's `d` under this warden's `ek`: KeyGen's `ρ` and the key identity fail.
#[test]
fn neg_another_wardens_d() {
    let f = fx(Kind::Honest);
    let other = fx_with(24, Kind::Honest);
    let (cv, hv) = Witness::new(&f.p, other.sk.clone()).values(&f.p);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CG_RHO, CP_KEY], || run_fit(&f.p, &cv, &hv));
}

/// A key outside CBD: `s_0` one larger at a coefficient whose KeyGen nibble `(0, 1, b2, b3)` is
/// re-encoded `(2, 0, b2, b3)`, under the `ek` of that `s`. Only the bit check fails.
fn key_cbd_bit_two() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let (cv0, _) = f.values();
    let slot = PRF_CALLS;
    let nib = |m: usize| (cv0.prf[slot][m / 2] >> (4 * (m % 2))) & 15;
    let m = (0..N).find(|&m| nib(m) & 3 == 2).unwrap();
    let mut s = *f.sk.s;
    s[0][m] += 1;
    let c = with_key(&f, &s, &f.sk.e, f.sk.clone());
    let (mut cv, _) = c.values();
    cv.noise[slot][m] += 1;
    cv.key_part(&c.p.pk);
    cv.dec_part(&c.p.ct);
    let mut m2 = [0u8; 32];
    byte_encode(1, &cv.b, &mut m2);
    let hv = regen(&c, &mut cv, &m2);
    let st = Statement::new(&c.p).unwrap();
    let mut t = st.traces(&cv, &hv);
    *cp_cell(&mut t[0], m, RB + 4 * slot) = Val::TWO;
    *cp_cell(&mut t[0], m, RB + 4 * slot + 1) = Val::ZERO;
    derive(st.cpoly(), &mut t[0]);
    (fit(&c.p, &cv, &hv), t)
}

#[test]
fn neg_cp_cbd_key_outside_cbd() {
    let (p, t) = key_cbd_bit_two();
    assert_rejected(|| run_traces(&p, t, &p), OOD);
}

#[test]
fn kill_cp_cbd_key_outside_cbd_verifies() {
    let (p, t) = key_cbd_bit_two();
    kill(&[CP_CBD], || run_traces(&p, t, &p));
}

// --- CP-BIT, CP-RND, CP-Q2, CP-DEC: m' = Compress_1(v' − sᵀ·u') ---

/// `b = 2` at a coefficient whose bit and next bit are 0, `y` and `q2` moved by one: the
/// decryption identity holds and the `m'` limb carries the next bit instead.
fn bit_two() -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let m = (0..N)
        .find(|&m| m % 16 < 15 && cv.b[m] == 0 && cv.b[m + 1] == 0 && cv.y[m].abs() <= 831)
        .unwrap();
    cv.b[m] = 2;
    cv.y[m] -= 1;
    cv.q2[m] -= 1;
    let mut m2 = w.m;
    m2[(m + 1) / 8] |= 1 << ((m + 1) % 8);
    let hv = regen(&f, &mut cv, &m2);
    (f.p.clone(), cv, hv)
}

#[test]
fn neg_cp_bit_m_bit_two() {
    let (p, cv, hv) = bit_two();
    assert_rejected(|| run_fit(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cp_bit_m_bit_two_verifies() {
    let (p, cv, hv) = bit_two();
    kill(&[CP_BIT], || run_fit(&p, &cv, &hv));
}

/// A bit 1 re-claimed as 0 with `y` moved by `⌈q/2⌋`: `y + 832` still fits 11 bits but exceeds
/// `1664 − b`, so only the slack side of the range check fails. A garbage ciphertext, as an
/// honest one leaves `|y|` (the decryption noise) far below 450.
fn rounded_down() -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Garbage);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let m = (0..N).find(|&m| cv.b[m] == 1 && cv.y[m] < -450).unwrap();
    cv.b[m] = 0;
    cv.y[m] += HALF_Q;
    assert!(cv.y[m] + Y_OFF < 1 << 11 && cv.y[m] + Y_OFF > 1664);
    let mut m2 = w.m;
    m2[m / 8] &= !(1 << (m % 8));
    let hv = regen(&f, &mut cv, &m2);
    (f.p.clone(), cv, hv)
}

#[test]
fn neg_cp_rnd_bit_rounded_down() {
    let (p, cv, hv) = rounded_down();
    assert_rejected(|| run_fit(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cp_rnd_bit_rounded_down_verifies() {
    let (p, cv, hv) = rounded_down();
    kill(&[CP_RND], || run_fit(&p, &cv, &hv));
}

/// A bit 0 re-claimed as 1 with `y` moved by `−⌈q/2⌋` below −832, stored as free cells.
#[test]
fn neg_cp_rnd_bit_rounded_up() {
    let f = fx(Kind::Garbage);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let m = (0..N).find(|&m| cv.b[m] == 0 && cv.y[m] > 450).unwrap();
    cv.b[m] = 1;
    cv.y[m] -= HALF_Q;
    let mut m2 = w.m;
    m2[m / 8] |= 1 << (m % 8);
    let hv = regen(&f, &mut cv, &m2);
    let st = Statement::new(&f.p).unwrap();
    let mut t = st.traces(&cv, &hv);
    let y = Val::from_i64(cv.y[m] + Y_OFF);
    set_free(&mut t[0], m, YB, 11, y);
    set_free(&mut t[0], m, YS, 11, Val::from_i64(1663) - y);
    derive(st.cpoly(), &mut t[0]);
    let p = fit(&f.p, &cv, &hv);
    assert_rejected(|| run_traces(&p, t.clone(), &p), OOD);
    kill(&[CP_RND], || run_traces(&p, t, &p));
}

/// A flipped bit with `y` kept and `q2` solved in `F_p`.
fn free_q2() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let m = 77;
    let wm = cv.y[m] + HALF_Q * cv.b[m] + Q * cv.q2[m];
    cv.b[m] ^= 1;
    let mut m2 = w.m;
    m2[m / 8] ^= 1 << (m % 8);
    let hv = regen(&f, &mut cv, &m2);
    let st = Statement::new(&f.p).unwrap();
    let mut t = st.traces(&cv, &hv);
    let q2 = Val::from_i64(wm - HALF_Q * cv.b[m] - cv.y[m]) * qinv() + Val::from_i64(Q_OFFSET);
    set_free(&mut t[0], m, Q2B, QBITS, q2);
    derive(st.cpoly(), &mut t[0]);
    (fit(&f.p, &cv, &hv), t)
}

#[test]
fn neg_cp_q2_free_quotient_flips_a_bit() {
    let (p, t) = free_q2();
    assert_rejected(|| run_traces(&p, t, &p), OOD);
}

#[test]
fn kill_cp_q2_free_quotient_flips_a_bit_verifies() {
    let (p, t) = free_q2();
    kill(&[CP_Q2], || run_traces(&p, t, &p));
}

#[test]
fn neg_cp_dec_quotient_off_by_one() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    cv.q2[200] += 1;
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CP_DEC], || run_fit(&f.p, &cv, &hv));
}

/// A wrong `m'` bit with `y`, `q2` kept (both in range): only the decryption identity fails.
#[test]
fn neg_cp_dec_wrong_m_bit() {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let m = (0..N)
        .find(|&m| cv.b[m] == 0 && cv.y[m] + Y_OFF < 1664)
        .unwrap();
    cv.b[m] = 1;
    let mut m2 = w.m;
    m2[m / 8] |= 1 << (m % 8);
    let hv = regen(&f, &mut cv, &m2);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CP_DEC], || run_fit(&f.p, &cv, &hv));
}

// --- CP-M, CP-CBD: the limbs T_cpoly exchanges with T_hash ---

/// G absorbs `m'` with limb 3 plus one, and T_cpoly sends that limb although its bits differ.
#[test]
fn neg_cp_m_limb_not_the_bits() {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let limb = u16::from_le_bytes([w.m[6], w.m[7]]);
    assert!(limb < u16::MAX);
    let mut m2 = w.m;
    m2[6..8].copy_from_slice(&(limb + 1).to_le_bytes());
    let hv = regen(&f, &mut cv, &m2);
    let mut t = traces(&f.p, &cv, &hv);
    // Limb 3 ends on row m = 48, where its sum is sent.
    *cp_cell(&mut t[0], 48, MW) += Val::ONE;
    let p = fit(&f.p, &cv, &hv);
    assert_rejected(|| run_traces(&p, t.clone(), &p), OOD);
    kill(&[CP_M], || run_traces(&p, t, &p));
}

/// A CBD nibble `(0, 1, b2, b3)` re-encoded as `(2, 0, b2, b3)`: the limb is unchanged, the
/// noise coefficient grows by one.
fn cbd_bit_two() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    let nib = |n: usize, m: usize| (cv.prf[n][m / 2] >> (4 * (m % 2))) & 15;
    let (n, m) = (0..PRF_CALLS * N)
        .map(|x| (x / N, x % N))
        .find(|&(n, m)| nib(n, m) & 3 == 2)
        .unwrap();
    cv.noise[n][m] += 1;
    cv.enc_part(&f.p.pk, &f.p.ct);
    let st = Statement::new(&f.p).unwrap();
    let mut t = st.traces(&cv, &hv);
    *cp_cell(&mut t[0], m, RB + 4 * n) = Val::TWO;
    *cp_cell(&mut t[0], m, RB + 4 * n + 1) = Val::ZERO;
    derive(st.cpoly(), &mut t[0]);
    (fit(&f.p, &cv, &hv), t)
}

#[test]
fn neg_cp_cbd_bit_two() {
    let (p, t) = cbd_bit_two();
    assert_rejected(|| run_traces(&p, t, &p), OOD);
}

#[test]
fn kill_cp_cbd_bit_two_verifies() {
    let (p, t) = cbd_bit_two();
    kill(&[CP_CBD], || run_traces(&p, t, &p));
}

/// Coefficient 4's nibble changed in T_cpoly (so its noise differs) while limb 1, the PRF
/// output, is still what it sends.
#[test]
fn neg_cp_pw_limb_not_the_nibbles() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    let st = Statement::new(&f.p).unwrap();
    let mut t = st.traces(&cv, &hv);
    let sent = *cp_cell(&mut t[0], 4, PW);
    cv.prf[0][2] ^= 0x01;
    cv.noise[0] = cbd2(&cv.prf[0]);
    cv.enc_part(&f.p.pk, &f.p.ct);
    let mut t = st.traces(&cv, &hv);
    // Limb 1 (coefficients 4..7) ends on row m = 4.
    *cp_cell(&mut t[0], 4, PW) = sent;
    let p = fit(&f.p, &cv, &hv);
    assert_rejected(|| run_traces(&p, t.clone(), &p), OOD);
    kill(&[CP_PW], || run_traces(&p, t, &p));
}

// --- CP-UR, CP-QU, CP-ENCU, CP-CU and their v twins: c' = Encrypt(ek, m', r') ---

fn groups_of(x: usize) -> [&'static str; 4] {
    if x < K {
        [CP_UR, CP_QU, CP_ENCU, CP_CU]
    } else {
        [CP_VR, CP_QV, CP_ENCV, CP_CV]
    }
}

/// Polynomial `x` (`u_0` or `v`) stored as `val + q` with the quotient one smaller.
fn non_canonical(x: usize) -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    let cb = cblk(x);
    let m = (0..N)
        .find(|&m| cv.val[x][m] + Q < 1 << 12 && cv.c[x][m] + (1 << cb.d) < 1 << cb.cbits)
        .unwrap();
    cv.val[x][m] += Q;
    cv.quot[x][m] -= 1;
    cv.c[x][m] += 1 << cb.d;
    (f.p.clone(), cv, hv)
}

#[test]
fn neg_cp_ur_vr_value_plus_q() {
    for x in [0, K] {
        let (p, cv, hv) = non_canonical(x);
        assert_rejected(|| run_fit(&p, &cv, &hv), OOD);
        kill(&[groups_of(x)[0]], || run_fit(&p, &cv, &hv));
    }
}

/// Polynomial `x` moved by one at a coefficient with its quotient solved in `F_p`, compressed
/// anew.
fn free_quotient(x: usize) -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    let m = (0..N).find(|&m| cv.val[x][m] < Q - 1).unwrap();
    let d = cblk(x).d;
    cv.val[x][m] += 1;
    let num = (cv.val[x][m] << d) + Q / 2;
    (cv.c[x][m], cv.rem[x][m]) = (num / Q, num % Q);
    cv.refresh_eq(&f.p.ct);
    let st = Statement::new(&f.p).unwrap();
    let mut t = st.traces(&cv, &hv);
    let quot = Val::from_i64(cv.quot[x][m] + Q_OFFSET) - qinv();
    set_free(&mut t[0], m, cblk(x).quot, QBITS, quot);
    derive(st.cpoly(), &mut t[0]);
    (fit(&f.p, &cv, &hv), t)
}

#[test]
fn neg_cp_qu_qv_free_quotient() {
    for x in [1, K] {
        let (p, t) = free_quotient(x);
        assert_rejected(|| run_traces(&p, t.clone(), &p), OOD);
        kill(&[groups_of(x)[1]], || run_traces(&p, t, &p));
    }
}

#[test]
fn neg_cp_encu_encv_quotient_off_by_one() {
    for x in [2, K] {
        let f = fx(Kind::Honest);
        let (mut cv, hv) = f.values();
        cv.quot[x][9] += 1;
        assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
        kill(&[groups_of(x)[2]], || run_fit(&f.p, &cv, &hv));
    }
}

/// `Compress_d` rounded up by one: the remainder goes negative.
#[test]
fn neg_cp_cu_cv_wrong_rounding() {
    for x in [0, K] {
        let f = fx(Kind::Honest);
        let (mut cv, hv) = f.values();
        let cb = cblk(x);
        let m = (0..N).find(|&m| cv.c[x][m] + 1 < 1 << cb.cbits).unwrap();
        cv.c[x][m] += 1;
        cv.rem[x][m] -= Q;
        cv.refresh_eq(&f.p.ct);
        assert!(!cv.eqc);
        assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
        kill(&[groups_of(x)[3]], || run_fit(&f.p, &cv, &hv));
    }
}

// --- CP-EQC, CP-PICK: the flag, both ways ---

/// `eqC = 1` for a garbage ciphertext: some coefficient differs.
#[test]
fn neg_cp_eqc_claims_equal() {
    let f = fx(Kind::Garbage);
    let (mut cv, hv) = f.values();
    cv.eqc = true;
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CP_EQC], || run_fit(&f.p, &cv, &hv));
}

/// `eqC = 0` for an honest package (the censorship attempt): no coefficient differs, so the
/// picked one has no inverse.
#[test]
fn neg_cp_eqc_claims_different() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    (cv.eqc, cv.pick) = (false, 0);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CP_PICK], || run_fit(&f.p, &cv, &hv));
}

// --- T_hash: the permutations and what they absorb ---

/// A seed claim whose limb 0 differs from the honest seed, with the stream output limb forged to
/// match it: T_keccak's permutation output is another, so the bus rejects it.
#[test]
fn neg_cg_recv_stream_output_forged() {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mut t = traces(&f.p, &cv, &hv);
    let w = t[1].width;
    let row = &mut t[1].values[ROW_STREAM * w..(ROW_STREAM + 1) * w];
    row[OUT] = Val::from_u64(row[OUT].as_canonical_u64() ^ 1);
    let mut seed = stream_out(&hv);
    seed[0] ^= 1;
    let p = with_claim(&f.p, Claim::Seed(seed));
    assert_rejected(|| run_traces(&p, t, &p), "Lookup");
}

/// G absorbs one more byte (`0x01` at byte 65) on an honest package: `K'`, `r'` change and the
/// complaint would look valid.
fn g_padding() -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let hv = regen_from_g(&f, &mut cv, &w.m, |st| st[8] ^= 0x0100);
    assert!(!cv.eqc);
    (f.p.clone(), cv, hv)
}

#[test]
fn neg_cg_blk_g_padding() {
    let (p, cv, hv) = g_padding();
    assert_rejected(|| run_fit(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cg_blk_g_padding_verifies() {
    let (p, cv, hv) = g_padding();
    kill(&[CG_BLK], || run_fit(&p, &cv, &hv));
}

/// G absorbs another key's `H(ek)` on an honest package.
#[test]
fn neg_cg_hek_other_key_hash() {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let other = keypair(32).1.h_ek;
    let hv = regen_from_g(&f, &mut cv, &w.m, |st| {
        for j in 0..16 {
            set_limb(st, 16 + j, le16(&other, j).into());
        }
    });
    assert!(!cv.eqc);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CG_HEK], || run_fit(&f.p, &cv, &hv));
}

/// The stream row absorbs another ctx, or another warden index, on an honest package.
#[test]
fn neg_cg_ctx_other_ctx_or_index() {
    let f = fx(Kind::Honest);
    let (cv0, hv0) = f.values();
    type Edit = fn(&mut [u64; 25]);
    let edits: [(&str, Edit); 2] = [
        ("ctx", |st| set_limb(st, 18, 0x1234)),
        ("index", |st| {
            set_limb(st, 1, u64::from(KIND_SEED) | u64::from(INDEX + 1) << 8)
        }),
    ];
    for (what, edit) in edits {
        let mut cv = cv0.clone();
        let mut inputs = hv0.inputs.to_vec();
        edit(&mut inputs[ROW_STREAM]);
        let hv = sync(&f.p, &mut cv, inputs);
        assert_ne!(fit(&f.p, &cv, &hv).claim, f.p.claim, "{what}");
        assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
        kill(&[CG_CTX], || run_fit(&f.p, &cv, &hv));
    }
}

/// G absorbs `m'` with limb 3 plus one while T_cpoly sends the honest limbs.
#[test]
fn neg_cg_m_g_absorbs_another_message() {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let mut m2 = w.m;
    m2[6] ^= 1;
    let hv = regen(&f, &mut cv, &m2);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_M, CP_MSEND], || run_fit(&f.p, &cv, &hv));
}

/// The stream row absorbs a `K'` other than G's output, on an honest package.
#[test]
fn neg_cg_k_stream_absorbs_another_key() {
    let f = fx(Kind::Honest);
    let (mut cv, hv0) = f.values();
    let mut inputs = hv0.inputs.to_vec();
    inputs[ROW_STREAM][0] ^= 1 << 32;
    let hv = sync(&f.p, &mut cv, inputs);
    assert_ne!(fit(&f.p, &cv, &hv).claim, f.p.claim);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_K], || run_fit(&f.p, &cv, &hv));
}

/// The PRF rows absorb an `r'` other than G's output, on an honest package.
#[test]
fn neg_cg_r_prf_rows_absorb_another_seed() {
    let f = fx(Kind::Honest);
    let (mut cv, hv0) = f.values();
    let mut inputs = hv0.inputs.to_vec();
    for st in &mut inputs[ROW_G + 1..ROW_STREAM] {
        st[0] ^= 1;
    }
    let hv = sync(&f.p, &mut cv, inputs);
    assert!(!cv.eqc);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_SEED], || run_fit(&f.p, &cv, &hv));
}

/// T_cpoly's noise from PRF outputs of another seed than the PRF rows', on an honest package.
#[test]
fn neg_cg_prf_noise_not_the_prf_outputs() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    for n in 0..PRF_CALLS {
        cv.prf[n] = prf(&[0xEE; 32], n as u8);
        cv.noise[n] = cbd2(&cv.prf[n]);
    }
    cv.enc_part(&f.p.pk, &f.p.ct);
    assert!(!cv.eqc);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_PRF, CP_PRF], || run_fit(&f.p, &cv, &hv));
}

// --- T_keccak: the permutations T_hash receives ---

/// One output bit of lane 24 (capacity, read by no other constraint) forged in T_keccak and in
/// T_hash alike: the bus balances, so only the upstream permutation constraints see it.
fn kec_forged_output() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mut t = traces(&f.p, &cv, &hv);
    let (r, kw, hw) = (ROW_G, t[2].width, t[1].width);
    let row = r * 24 + 23;
    let cols: &mut p3_keccak_air::KeccakCols<Val> = core::borrow::BorrowMut::borrow_mut(
        &mut t[2].values[row * kw..row * kw + p3_keccak_air::NUM_KECCAK_COLS],
    );
    let cell = &mut cols.a_prime_prime[4][4][0];
    *cell = Val::from_u64(cell.as_canonical_u64() ^ 1);
    let out = &mut t[1].values[r * hw + OUT + 4 * 24];
    *out = Val::from_u64(out.as_canonical_u64() ^ 1);
    (f.p.clone(), t)
}

#[test]
fn neg_kec_air_forged_output() {
    let (p, t) = kec_forged_output();
    assert_rejected(|| run_traces(&p, t, &p), OOD);
}

#[test]
fn kill_kec_air_forged_output_verifies() {
    let (p, t) = kec_forged_output();
    kill(&[KEC_AIR], || run_traces(&p, t, &p));
}

/// T_keccak proves KeyGen's G and a KeyGen PRF in swapped order: its tags come from the
/// verifier's `kperm`, so T_hash's inputs and outputs no longer match.
fn kec_perms_swapped() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mut t = traces(&f.p, &cv, &hv);
    let mut swapped = hv.inputs.to_vec();
    swapped.swap(ROW_KG, ROW_KG + 2);
    t[2] = fill_keccak(&swapped, Statement::new(&f.p).unwrap().heights[2]);
    (f.p.clone(), t)
}

#[test]
fn neg_kec_send_perms_swapped() {
    let (p, t) = kec_perms_swapped();
    assert_rejected(|| run_traces(&p, t, &p), "Lookup");
}

#[test]
fn kill_kec_send_perms_swapped_verifies() {
    let (p, t) = kec_perms_swapped();
    kill(&[KEC_SEND, CG_RECV], || run_traces(&p, t, &p));
}

// --- README coverage ---

/// Every group in README §Constraints is a kill switch in the code and is turned off by some
/// test's `kill(...)`.
#[test]
fn kill_switches_cover_the_readme() {
    let readme = include_str!("../README.md");
    let ids: Vec<&str> = readme
        .lines()
        .filter(|l| l.starts_with("| `C") || l.starts_with("| `K"))
        .filter_map(|l| l.split('`').nth(1))
        .collect();
    let code = [
        include_str!("cpoly.rs"),
        include_str!("hash.rs"),
        include_str!("keccak.rs"),
    ]
    .concat();
    let consts: Vec<&str> = code
        .lines()
        .filter_map(|l| l.strip_prefix("pub const "))
        .filter(|l| l.contains(": &str = \""))
        .filter_map(|l| l.split('"').nth(1))
        .filter(|id| id.contains('-'))
        .collect();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort();
    let mut sorted_consts = consts.clone();
    sorted_consts.sort();
    assert_eq!(sorted_ids, sorted_consts, "README groups vs code constants");
    let tests = include_str!("tests.rs");
    // `kill(&[..])` calls, and the group the row-edit helpers kill (their first argument).
    let mut kills: Vec<&str> = tests
        .split("kill(&[")
        .skip(1)
        .filter_map(|s| s.split(']').next())
        .collect();
    for helper in ["assert_row_edit(", "assert_keygen_edit("] {
        kills.extend(
            tests
                .split(helper)
                .skip(2)
                .filter_map(|s| s.split(',').next()),
        );
    }
    let kills = kills.join(",");
    // The u/v tests kill `groups_of(x)[..]` for both polynomials.
    let of = tests.split("fn groups_of").nth(1).unwrap();
    let of = &of[..of.find("\n}\n").unwrap()];
    for id in ids {
        let name = id.replace('-', "_");
        if kills.contains("groups_of(") && of.contains(&name) {
            continue;
        }
        assert!(
            kills.split(',').any(|k| k.trim() == name),
            "{id} has no kill test"
        );
    }
}

// --- constraints whose removal no other test caught ---

/// The rows of `f` with KeyGen seed `sigma` and Decaps' G absorbing `cv`'s bits, edited by
/// `edit`; T_cpoly's Encrypt slots and the flag follow.
fn assemble(
    f: &Fx,
    cv: &mut CpolyValues,
    sigma: &[u8; 32],
    edit: impl FnOnce(&mut Vec<[u64; 25]>),
) -> HashValues {
    let mut m2 = [0u8; 32];
    byte_encode(1, &cv.b, &mut m2);
    let (kp, rp) = g(&m2, &f.p.pk.h_ek);
    let abs = Absorbed {
        d: &f.sk.d,
        sigma,
        m: &m2,
        r: &rp,
        k: &kp,
    };
    let mut inputs = perm_inputs(&f.p.hash_air(), &abs).to_vec();
    edit(&mut inputs);
    sync(&f.p, cv, inputs)
}

/// An honest package whose row edit by `edit` changes the claim: rejected by `group` only.
fn assert_row_edit(group: &'static str, edit: impl Fn(&mut Vec<[u64; 25]>)) {
    let f = fx(Kind::Honest);
    let (mut cv, _) = f.values();
    let sigma = g_keygen(&f.sk.d).1;
    let hv = assemble(&f, &mut cv, &sigma, edit);
    assert_ne!(
        fit(&f.p, &cv, &hv).claim,
        f.p.claim,
        "the edit must change the claim"
    );
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[group], || run_fit(&f.p, &cv, &hv));
}

/// KeyGen rows edited (`kg` on `G(d‖3)`, `prf` on `PRF(σ', n)`) under an `ek` made to match
/// them, so only the edited constant is wrong: the complaint is from a key outside ML-KEM-768.
fn keygen_edit(
    kg: impl Fn(&mut [u64; 25]),
    prf_edit: impl Fn(usize, &mut [u64; 25]),
) -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let mut inputs = inputs_for(&f, &[0; 32], &[0; 32], &[0; 32]);
    kg(&mut inputs[ROW_KG]);
    let bytes = |st: &[u64; 25]| -> Vec<u8> {
        let mut o = *st;
        keccak_f1600(&mut o);
        o.iter().flat_map(|l| l.to_le_bytes()).collect()
    };
    let g_out = bytes(&inputs[ROW_KG]);
    let (rho, sigma): ([u8; 32], [u8; 32]) = (
        g_out[..32].try_into().unwrap(),
        g_out[32..64].try_into().unwrap(),
    );
    let mut key_rows = Vec::new();
    let mut key_prf = [[0u8; PRF_LEN]; KEY_PRFS];
    for (n, out) in key_prf.iter_mut().enumerate() {
        let mut st = inputs[ROW_KG + 1 + n];
        for j in 0..16 {
            set_limb(&mut st, j, le16(&sigma, j).into());
        }
        prf_edit(n, &mut st);
        out.copy_from_slice(&bytes(&st)[..PRF_LEN]);
        key_rows.push(st);
    }
    let s: [Poly; K] = core::array::from_fn(|j| cbd2(&key_prf[j]));
    let e: [Poly; K] = core::array::from_fn(|j| cbd2(&key_prf[K + j]));
    let mut tmp = vec![0u8; wardens_crypto::EK_LEN];
    tmp[wardens_crypto::EK_LEN - 32..].copy_from_slice(&rho);
    let a = PublicKey::from_bytes(&tmp).unwrap().a;
    let c = with_ek(&f, ek_from(&rho, &a, &s, &e), f.sk.clone());
    let (mut cv, _) = c.values();
    for (n, bytes) in key_prf.iter().enumerate() {
        cv.prf[PRF_CALLS + n] = *bytes;
        cv.noise[PRF_CALLS + n] = cbd2(bytes);
    }
    cv.key_part(&c.p.pk);
    cv.dec_part(&c.p.ct);
    let g_in = inputs[ROW_KG];
    let hv = assemble(&c, &mut cv, &sigma, |inp| {
        inp[ROW_KG] = g_in;
        inp[ROW_KG + 1..ROW_G].copy_from_slice(&key_rows);
    });
    assert!(cv.in_range());
    (c.p.clone(), cv, hv)
}

fn assert_keygen_edit(
    group: &'static str,
    kg: impl Fn(&mut [u64; 25]),
    prf_edit: impl Fn(usize, &mut [u64; 25]),
) {
    let (p, cv, hv) = keygen_edit(kg, prf_edit);
    assert_rejected(|| run_fit(&p, &cv, &hv), OOD);
    kill(&[group], || run_fit(&p, &cv, &hv));
}

/// A malformed claim about an honest package with `eqC = 0` on row 0 only and 1 on every other
/// row, no pick: row 0 satisfies CP-CLAIM and the last row the pick sum.
fn eqc_changes_between_rows() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mut t = traces(&f.p, &cv, &hv);
    *cp_cell(&mut t[0], N - 1, EQC) = Val::ZERO;
    (with_claim(&f.p, Claim::Malformed), t)
}

#[test]
fn neg_cp_eqk_flag_changes_between_rows() {
    let (p, t) = eqc_changes_between_rows();
    assert_rejected(|| run_traces(&p, t, &p), OOD);
}

#[test]
fn kill_cp_eqk_flag_changes_between_rows_verifies() {
    let (p, t) = eqc_changes_between_rows();
    kill(&[CP_EQK], || run_traces(&p, t, &p));
}

#[test]
fn neg_cp_pick_claims_different_without_a_pick() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    (cv.eqc, cv.pick) = (false, u32::MAX);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), OOD);
    kill(&[CP_PICK], || run_fit(&f.p, &cv, &hv));
}

/// An Encrypt PRF row (`e1_0`'s, `N = 3` → 4) and a KeyGen PRF row (`s_0`'s, `N = 0` → 1)
/// absorbing another counter.
#[test]
fn neg_cg_prfn_counter() {
    assert_row_edit(CG_PRFN, |inp| set_limb(&mut inp[ROW_G + 4], 16, 4 | 0x1F00));
    assert_keygen_edit(
        CG_PRFN,
        |_| {},
        |n, st| {
            if n == 0 {
                set_limb(st, 16, 1 | 0x1F00);
            }
        },
    );
}

/// The stream header (`76 01` for `76 02`), the stream's and an Encrypt PRF's padding on an
/// honest package; KeyGen's domain byte (`k = 2`) and a KeyGen PRF's padding under a matching
/// `ek`.
#[test]
fn neg_cg_blk_headers_and_pads() {
    assert_row_edit(CG_BLK, |inp| set_limb(&mut inp[ROW_STREAM], 0, 0x0176));
    assert_row_edit(CG_BLK, |inp| set_limb(&mut inp[ROW_STREAM], 34, 0x011F));
    assert_row_edit(CG_BLK, |inp| set_limb(&mut inp[ROW_G + 1], 67, 0x8001));
    assert_keygen_edit(CG_BLK, |st| set_limb(st, 16, 0x0602), |_, _| {});
    assert_keygen_edit(
        CG_BLK,
        |_| {},
        |n, st| {
            if n == 4 {
                set_limb(st, 67, 0x8001);
            }
        },
    );
}

/// The stream permutation with a nonzero capacity lane: T_keccak permutes that state, T_hash
/// receives capacity zero.
#[test]
fn neg_cg_recv_capacity_nonzero() {
    let f = fx(Kind::Honest);
    let (mut cv, hv0) = f.values();
    let mut inputs = hv0.inputs.to_vec();
    inputs[ROW_STREAM][20] ^= 1;
    let hv = sync(&f.p, &mut cv, inputs);
    assert_ne!(fit(&f.p, &cv, &hv).claim, f.p.claim);
    assert_rejected(|| run_fit(&f.p, &cv, &hv), "Lookup");
}

/// `prove_complaint`'s last step: a proof that does not verify is not returned.
#[test]
fn prove_checked_refuses_a_bad_witness() {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mal = with_claim(&f.p, Claim::Malformed);
    assert_rejected(|| prove_checked(&mal, &cv, &hv, &MIX).map(|_| ()), OOD);
    let bytes = prove_checked(&f.p, &cv, &hv, &MIX).unwrap();
    verify_public(&f.p, &bytes).unwrap();
}

/// Mixed mutations (flips, overwrites, insertions, deletions, spliced ranges) of a valid proof
/// are refused without a panic.
#[test]
fn mixed_mutations_never_panic() {
    let (p, proof) = proved();
    let mut rng = StdRng::seed_from_u64(0xF022);
    for i in 0..300 {
        let mut b = proof.clone();
        let n = b.len();
        let pos = rng.random_range(0..n);
        match i % 5 {
            0 => b[pos] = rng.random(),
            1 => b.insert(pos, rng.random()),
            2 => {
                b.remove(pos);
            }
            3 => {
                let len = rng.random_range(1..64).min(n - pos);
                rng.fill_bytes(&mut b[pos..pos + len]);
            }
            _ => {
                let from = rng.random_range(0..n - 64);
                let chunk = b[from..from + 64].to_vec();
                let at = rng.random_range(0..n - 64);
                b[at..at + 64].copy_from_slice(&chunk);
            }
        }
        if b == *proof {
            continue;
        }
        match verify_complaint(&p.pk.ek, &p.ct.bytes, p.index, &p.ctx, &p.claim, &b) {
            Ok(()) => panic!("mutation {i}: accepted"),
            Err(ComplaintError::Panic) => panic!("mutation {i}: panicked"),
            Err(_) => {}
        }
    }
}

// --- adversarial cheats: the claim's mirror and edge cases ---

/// Warden `f`'s ciphertext with `v`'s coefficient 0 (row 255) changed and the decryption kept:
/// `eqC` is 0, and the only difference sits on the last row.
fn ct_off_on_the_last_row(f: &Fx) -> Public {
    let m = f.witness().m;
    for bit in 0..4 {
        let mut ct = f.p.ct.bytes.clone();
        ct[C1_LEN] ^= 1 << bit;
        let p = Public::new(&f.p.pk.ek, &ct, INDEX, &CTX, &Claim::Malformed).unwrap();
        if Witness::new(&p, f.sk.clone()).m == m {
            return p;
        }
    }
    panic!("no change of the nibble keeps the decryption");
}

/// A seed claim on a ciphertext that does not re-encrypt, with `eqC = 1` on row 0 only (its
/// coefficients match) and 0 below, where the pick is: CP-CLAIM, CP-EQC and CP-PICK hold.
fn seed_claim_flag_on_row_0_only() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::Honest);
    let p = ct_off_on_the_last_row(&f);
    let (cv, hv) = Witness::new(&p, f.sk.clone()).values(&p);
    assert!(!cv.eqc && cv.in_range());
    assert_eq!(cv.pick as usize, K * N);
    let p = with_claim(&p, Claim::Seed(stream_out(&hv)));
    let mut t = traces(&p, &cv, &hv);
    *cp_cell(&mut t[0], N - 1, EQC) = Val::ONE;
    (p, t)
}

#[test]
fn neg_cp_eqk_seed_claim_flag_on_row_0_only() {
    let (p, t) = seed_claim_flag_on_row_0_only();
    assert_rejected(|| run_traces(&p, t, &p), OOD);
}

#[test]
fn kill_cp_eqk_seed_claim_flag_on_row_0_only_verifies() {
    let (p, t) = seed_claim_flag_on_row_0_only();
    kill(&[CP_EQK], || run_traces(&p, t, &p));
}

/// A seed claim about an honest ciphertext with the top bit of seed byte `at` flipped.
fn seed_byte_flipped(at: usize) -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mut seed = stream_out(&hv);
    seed[at] ^= 0x80;
    (with_claim(&f.p, Claim::Seed(seed)), cv, hv)
}

/// Bytes 0 and 31: the low byte of limb 0 and the high byte of limb 15.
#[test]
fn neg_cg_claim_seed_differs_in_the_first_or_last_byte() {
    for at in [0, 31] {
        let (p, cv, hv) = seed_byte_flipped(at);
        assert_rejected(|| run(&p, &cv, &hv), OOD);
        kill(&[CG_CLAIM], || run(&p, &cv, &hv));
    }
}

/// Through the public verifier, a seed claim's proof refuses its seed with any one byte changed.
#[test]
fn seed_claim_refuses_every_one_byte_change() {
    let (p, proof) = proved();
    let Claim::Seed(seed) = p.claim else {
        panic!("a seed claim")
    };
    for at in 0..32 {
        let mut other = seed;
        other[at] ^= 1 << (at % 8);
        let claim = Claim::Seed(other);
        let r = verify_complaint(&p.pk.ek, &p.ct.bytes, p.index, &p.ctx, &claim, proof);
        assert!(
            matches!(r, Err(ComplaintError::Stark(_))),
            "byte {at}: {r:?}"
        );
    }
}

/// A verified complaint fills the setup cache, and a hit verifies the same proof; the cache is
/// keyed by the whole statement, so no other statement or a bad proof gets through on it.
#[test]
fn verified_setup_is_cached_and_bound_to_its_statement() {
    let (p, proof) = proved();
    verify_public(p, proof).unwrap();
    let first = cached(p).expect("cached after a verified proof");
    verify_public(p, proof).expect("a cache hit verifies");
    assert!(Arc::ptr_eq(&first, &cached(p).unwrap()));

    let mut other_ctx = p.clone();
    other_ctx.ctx = [0xC8; 32];
    let mut other_claim = p.clone();
    other_claim.claim = Claim::Seed([9; 32]);
    for (what, q) in [("ctx", &other_ctx), ("claim", &other_claim)] {
        assert!(cached(q).is_none(), "{what}");
        assert!(verify_public(q, proof).is_err(), "{what}");
        assert!(cached(q).is_none(), "{what}: a refusal is not cached");
    }
    let mut bad = proof.clone();
    bad[proof.len() / 2] ^= 1;
    assert!(verify_public(p, &bad).is_err());
    verify_public(p, proof).expect("the cache survives a bad proof");
}
