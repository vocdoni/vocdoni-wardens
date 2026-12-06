//! Complaints through the public API, ml-kem differentials in the circuit, zero knowledge, and a
//! negative test per cheat; each `kill_*` turns off the groups that reject a cheat and shows the
//! cheat then verifies. Run in release: debug builds check constraints in the prover and panic.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

use ballot::keccak_ref::keccak_f1600;
use circuit::blind::{BLIND_RING, unmasked_terminal_with};
use circuit::config::LOG_BLOWUP;
use circuit::stark::StarkError;
use p3_air::symbolic::AirLayout;
use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::InteractionSymbolicBuilder;
use p3_matrix::dense::RowMajorMatrix;
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};
use wardens_crypto::{KemDecapsKey, KemSeed};
use zeroize::Zeroizing;

use crate::Val;
use crate::cpoly::*;
use crate::groups::with_disabled;
use crate::hash::*;
use crate::native::tests::{encaps, keypair, l3_ciphertexts};
use crate::native::*;
use crate::proof::*;

const INDEX: u8 = 2;
const CTX: [u8; 32] = [0xC7; 32];
const MIX: [u8; 32] = [0x4D; 32];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A valid ciphertext with the right `h`: no complaint exists.
    Honest,
    /// A valid ciphertext with one bit of `h` flipped.
    WrongH,
    /// 1088 random bytes as the ciphertext.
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
    let mut h = stream_h(&key, &CTX, INDEX);
    match kind {
        Kind::Honest => {}
        Kind::WrongH => h[31] ^= 1,
        Kind::Garbage => rng.fill_bytes(&mut ct),
    }
    let p = Public::new(&pk.ek, &ct, INDEX, &CTX, &h).unwrap();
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

    fn prove(&self) -> Result<Vec<u8>, ComplaintError> {
        let p = &self.p;
        prove_complaint(&self.seed, &p.pk.ek, &p.ct.bytes, p.index, &p.ctx, &p.h)
    }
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

/// The Encrypt PRF rows' outputs become T_cpoly's noise; the re-encryption and `eqH` follow
/// `inputs`.
fn sync(p: &Public, cv: &mut CpolyValues, inputs: Vec<[u64; 25]>) -> HashValues {
    for n in 0..PRF_CALLS {
        let mut st = inputs[ROW_G + 1 + n];
        keccak_f1600(&mut st);
        let bytes: Vec<u8> = st.iter().flat_map(|l| l.to_le_bytes()).collect();
        cv.prf[n].copy_from_slice(&bytes[..PRF_LEN]);
        cv.noise[n] = cbd2(&cv.prf[n]);
    }
    cv.enc_part(&p.pk, &p.ct);
    let hv = HashValues::new(&p.hash_air(), Zeroizing::new(inputs));
    cv.eqh = hv.eqh;
    hv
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

#[test]
fn wrong_h_is_a_valid_complaint() {
    let f = fx(Kind::WrongH);
    let (cv, hv) = f.values();
    assert!(cv.eqc && !hv.eqh && cv.in_range());
    let proof = f.prove().unwrap();
    let p = &f.p;
    verify_complaint(&p.pk.ek, &p.ct.bytes, INDEX, &CTX, &p.h, &proof).unwrap();
    // Every other public input is another statement, whose transcript the proof does not match.
    let (_, other_pk) = keypair(30);
    let mut h2 = p.h;
    h2[0] ^= 1;
    let mut ct2 = p.ct.bytes.clone();
    ct2[100] ^= 1;
    let v = |ek: &[u8], ct: &[u8], i: u8, ctx: &[u8; 32], h: &[u8; 32]| {
        verify_complaint(ek, ct, i, ctx, h, &proof)
    };
    for (what, r) in [
        ("h", v(&p.pk.ek, &p.ct.bytes, INDEX, &CTX, &h2)),
        ("ctx", v(&p.pk.ek, &p.ct.bytes, INDEX, &[1; 32], &p.h)),
        ("index", v(&p.pk.ek, &p.ct.bytes, INDEX + 1, &CTX, &p.h)),
        ("ciphertext", v(&p.pk.ek, &ct2, INDEX, &CTX, &p.h)),
        ("key", v(&other_pk.ek, &p.ct.bytes, INDEX, &CTX, &p.h)),
    ] {
        assert!(matches!(r, Err(ComplaintError::Stark(_))), "{what}: {r:?}");
    }
    assert!(matches!(
        v(&p.pk.ek, &p.ct.bytes, 0, &CTX, &p.h),
        Err(ComplaintError::Index)
    ));
}

#[test]
fn garbage_ciphertext_is_a_valid_complaint() {
    let f = fx(Kind::Garbage);
    // The warden's real decapsulation (ml-kem, implicit rejection) does not reproduce h.
    let wct = wardens_crypto::Ciphertext::from_slice(&f.p.ct.bytes).unwrap();
    let key = KemDecapsKey::from_seed(&f.seed).decaps(&wct);
    assert_ne!(stream_h(key.as_bytes(), &CTX, INDEX), f.p.h);
    let (cv, hv) = f.values();
    assert!(!cv.eqc && !hv.eqh);
    let proof = f.prove().unwrap();
    let p = &f.p;
    verify_complaint(&p.pk.ek, &p.ct.bytes, INDEX, &CTX, &p.h, &proof).unwrap();
}

/// The prover refuses; a forced proof satisfies every constraint but `eqC·eqH = 0`.
#[test]
fn honest_package_has_no_complaint() {
    let f = fx(Kind::Honest);
    assert!(matches!(f.prove(), Err(ComplaintError::Opens)));
    let (cv, hv) = f.values();
    assert!(cv.eqc && hv.eqh);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
}

#[test]
fn kill_cp_notboth_honest_package_verifies() {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    kill(&[CP_NOTBOTH], || run(&f.p, &cv, &hv));
}

/// A voter copies an honest ciphertext into its own package (another ctx) with the honest `h`:
/// the complaint is valid and carries none of the secrets the copy decapsulates to.
#[test]
fn copied_ciphertext_is_a_valid_complaint_revealing_nothing() {
    let honest = fx(Kind::Honest);
    let (ek, ct, h) = (&honest.p.pk.ek, &honest.p.ct.bytes, honest.p.h);
    let ctx2 = [0x99; 32];
    let proof = prove_complaint(&honest.seed, ek, ct, INDEX, &ctx2, &h).unwrap();
    verify_complaint(ek, ct, INDEX, &ctx2, &h, &proof).unwrap();
    let p2 = Public::new(ek, ct, INDEX, &ctx2, &h).unwrap();
    let st = Statement::new(&p2).unwrap();
    assert_eq!(st.pvs[0].len(), CPOLY_PUBLIC_VALUES);
    assert!(st.pvs[1].is_empty() && st.pvs[2].is_empty());
    let w = Witness::new(&p2, honest.sk.clone());
    assert_eq!(w.kp, honest.key, "the copy decapsulates to the honest K");
    for (what, secret) in [
        ("m'", w.m),
        ("K'", w.kp),
        ("r'", w.rp),
        ("stream(K', ctx2)", stream_h(&w.kp, &ctx2, INDEX)),
    ] {
        assert!(!proof.windows(16).any(|x| x == &secret[..16]), "{what}");
    }
}

/// Audit L3 ciphertexts: the trace's `eqC` and the G row's `K'` against ml-kem's Decaps.
#[test]
fn decaps_differential_in_the_circuit() {
    let (seed, pk) = keypair(22);
    let (_, other) = keypair(23);
    let sk = SecretKey::from_seed(&seed, &pk).unwrap();
    let dk = KemDecapsKey::from_seed(&seed);
    for (what, ct) in l3_ciphertexts(&pk, &other) {
        let p = Public::new(&pk.ek, &ct, INDEX, &CTX, &[0x5A; 32]).unwrap();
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
fn tie_and_all_ff_ciphertexts_are_valid_complaints() {
    let (seed, pk) = keypair(22);
    let (_, other) = keypair(23);
    for (what, ct) in l3_ciphertexts(&pk, &other) {
        if what != "decompress ties" && what != "all 0xFF" {
            continue;
        }
        let h = [0x5A; 32];
        let proof = prove_complaint(&seed, &pk.ek, &ct, INDEX, &CTX, &h).unwrap();
        verify_complaint(&pk.ek, &ct, INDEX, &CTX, &h, &proof).unwrap();
    }
}

#[test]
fn prove_refuses_another_key_index_0_or_a_bad_ciphertext() {
    let f = fx(Kind::WrongH);
    let (other, _) = keypair(31);
    let p = &f.p;
    let r = prove_complaint(&other, &p.pk.ek, &p.ct.bytes, INDEX, &CTX, &p.h);
    assert!(matches!(
        r,
        Err(ComplaintError::Native(NativeError::KeyMismatch))
    ));
    let r = prove_complaint(&f.seed, &p.pk.ek, &p.ct.bytes, 0, &CTX, &p.h);
    assert!(matches!(r, Err(ComplaintError::Index)));
    let r = prove_complaint(&f.seed, &p.pk.ek, &p.ct.bytes[1..], INDEX, &CTX, &p.h);
    assert!(matches!(r, Err(ComplaintError::Native(NativeError::Ct))));
}

// --- wire, zero knowledge, soundness bits ---

/// One proved complaint, shared.
fn proved() -> &'static (Public, Vec<u8>) {
    static P: OnceLock<(Public, Vec<u8>)> = OnceLock::new();
    P.get_or_init(|| {
        let f = fx(Kind::WrongH);
        let proof = f.prove().unwrap();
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
        postcard::from_bytes::<p3_batch_stark::BatchProof<circuit::config::Config>>(&b[1..])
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

#[test]
fn wire_is_strict() {
    let (p, proof) = proved();
    assert_eq!(proof[0], COMPLAINT_PROOF_VERSION);
    verify_public(p, proof).unwrap();
    for version in [
        circuit::wire::PROOF_VERSION,
        0x54,
        0x53,
        0x5D,
        0x5E,
        0x73,
        0x74,
        0x85,
        0x86,
    ] {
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

/// Truncations and byte flips of a valid proof are refused, and never by a panic.
#[test]
fn mutated_proofs_never_panic() {
    let (p, proof) = proved();
    let v = |bytes: &[u8]| verify_complaint(&p.pk.ek, &p.ct.bytes, p.index, &p.ctx, &p.h, bytes);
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
    let f = fx(Kind::WrongH);
    let (a, b) = (f.prove().unwrap(), f.prove().unwrap());
    assert_ne!(a, b);
    verify_public(&f.p, &a).unwrap();
    verify_public(&f.p, &b).unwrap();
}

/// Each table's published LogUp terminal differs from the one its own tuples give, which an
/// observer could recompute from a guessed witness; with the ring off they are equal.
#[test]
fn terminals_are_masked() {
    let f = fx(Kind::WrongH);
    let (cv, hv) = f.values();
    let proved = || {
        let st = Statement::new(&f.p).unwrap();
        let pd = st.setup().unwrap();
        let mut t = st.traces(&cv, &hv);
        let proof = st.prove(&pd, &mut t, &MIX).unwrap();
        (0..3)
            .map(|i| {
                let published = proof.lookup_terminals[i].as_ref().map(|t| t.0);
                let own = unmasked_terminal_with(
                    &public_config(),
                    &st.tables,
                    i,
                    &t,
                    &st.pvs,
                    &proof,
                    &pd.common,
                );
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

/// 100 conjectured bits under the complaint profile without the batch PoW, and the one bit of
/// PoW kept as margin: at P16 it lifts the binding batch-combination term past 101.
#[test]
fn complaint_keeps_100_bits() {
    let st = Statement::new(&proved().0).unwrap();
    assert_eq!(st.heights, [256, 128, 512]);
    assert_eq!(COMPLAINT_BATCH_POW_BITS, 1);
    let b = crate::security::bits(&st);
    let none = crate::security::bits_with(&st, 0);
    eprintln!(
        "{} batch PoW {COMPLAINT_BATCH_POW_BITS}: {b}; without: {none}",
        circuit::config::PROFILE
    );
    assert!(none.conjectured >= 100.0, "{none}");
    assert!(b.conjectured >= none.conjectured, "{b}");
    let margin = if LOG_BLOWUP == 4 { 101.0 } else { 100.0 };
    assert!(b.conjectured >= margin, "{b}");
}

#[test]
fn constraint_degree_at_most_3() {
    let st = Statement::new(&proved().0).unwrap();
    for t in &st.tables[..2] {
        let sym = InteractionSymbolicBuilder::<Val, circuit::config::Challenge>::from_air(
            t,
            AirLayout::from_air::<Val>(t),
        );
        let max = sym
            .base_constraints()
            .iter()
            .map(|c| c.degree_multiple())
            .max();
        assert_eq!(max, Some(3));
    }
}

/// A table whose quotient outgrows `2^LOG_BLOWUP` chunks would verify with no low-degree
/// guarantee (circuit `tests/quotient_rate.rs`).
#[test]
fn quotient_chunks_fit_the_fri_rate() {
    let proof = decode_proof(&proved().1).unwrap();
    for (i, inst) in proof.opened_values.instances.iter().enumerate() {
        let chunks = inst.base_opened_values.quotient_chunks.len();
        assert!(chunks <= 1 << LOG_BLOWUP, "table {i}: {chunks}");
    }
}

// --- CG-RHO, CP-Q1, CP-KEY, CP-CBD: s, e from KeyGen(d), and t = A·s + e ---

/// The in-circuit KeyGen against ml-kem: the KeyGen G row outputs `ek`'s `ρ`, and the CBD of
/// the KeyGen PRF slots re-encodes ml-kem's `ek` from `from_seed((d, z))`.
#[test]
fn keygen_rows_match_ml_kem() {
    use ml_kem::kem::KeyExport;
    let f = fx(Kind::WrongH);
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

/// Warden `f`'s statement with `ek = ρ_f || NTT(A_f·s + e)` for `(s, e)` given, a fresh valid
/// ciphertext to it and a wrong `h`.
fn with_key(f: &Fx, s: &[Poly; K], e: &[Poly; K], sk: SecretKey) -> Fx {
    with_ek(f, ek_from(&f.p.pk.rho, &f.p.pk.a, s, e), sk)
}

/// Warden `f`'s seed and `sk` under `ek`, a fresh valid ciphertext to it and a wrong `h`.
fn with_ek(f: &Fx, ek: Vec<u8>, sk: SecretKey) -> Fx {
    let pk = PublicKey::from_bytes(&ek).unwrap();
    let (ct, key) = encaps(&pk, &[3; 32]);
    let mut h = stream_h(&key, &CTX, INDEX);
    h[0] ^= 1;
    Fx {
        seed: KemSeed::from_bytes(f.seed.as_bytes()),
        sk,
        p: Public::new(&ek, &ct, INDEX, &CTX, &h).unwrap(),
        key,
    }
}

/// Warden 24's `d` under an `ek` with warden 21's `ρ` and warden 24's `t`: everything holds but
/// KeyGen's `ρ` (wrong `d`).
#[test]
fn neg_cg_rho_wrong_d() {
    let (f, o) = (fx(Kind::WrongH), fx_with(24, Kind::WrongH));
    let c = with_key(&f, &o.sk.s, &o.sk.e, o.sk.clone());
    let (cv, hv) = c.values();
    assert!(cv.in_range());
    assert_rejected(|| run(&c.p, &cv, &hv), OOD);
    kill(&[CG_RHO], || run(&c.p, &cv, &hv));
}

/// Warden 21's `d` under an `ek` with its `ρ` but warden 24's `t` (ek from another `d`): only
/// the key identity fails.
fn t_not_from_d() -> Fx {
    let (f, o) = (fx(Kind::WrongH), fx_with(24, Kind::WrongH));
    with_key(&f, &o.sk.s, &o.sk.e, f.sk.clone())
}

#[test]
fn neg_cp_key_t_not_from_d() {
    let c = t_not_from_d();
    let (cv, hv) = c.values();
    assert_rejected(|| run(&c.p, &cv, &hv), OOD);
    kill(&[CP_KEY], || run(&c.p, &cv, &hv));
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
    (c.p, t)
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
    let f = fx(Kind::WrongH);
    let (mut cv, hv) = f.values();
    cv.q1[1][40] += 1;
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CP_KEY], || run(&f.p, &cv, &hv));
}

/// Another warden's `d` under this warden's `ek`: KeyGen's `ρ` and the key identity fail.
#[test]
fn neg_another_wardens_d() {
    let f = fx(Kind::WrongH);
    let other = fx_with(24, Kind::WrongH);
    let (cv, hv) = Witness::new(&f.p, other.sk.clone()).values(&f.p);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CG_RHO, CP_KEY], || run(&f.p, &cv, &hv));
}

/// A key outside CBD: `s_0` one larger at a coefficient whose KeyGen nibble `(0, 1, b2, b3)` is
/// re-encoded `(2, 0, b2, b3)`, under the `ek` of that `s`. Only the bit check fails.
fn key_cbd_bit_two() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::WrongH);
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
    (c.p.clone(), t)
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
    let f = fx(Kind::WrongH);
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
    assert_rejected(|| run(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cp_bit_m_bit_two_verifies() {
    let (p, cv, hv) = bit_two();
    kill(&[CP_BIT], || run(&p, &cv, &hv));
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
    assert_rejected(|| run(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cp_rnd_bit_rounded_down_verifies() {
    let (p, cv, hv) = rounded_down();
    kill(&[CP_RND], || run(&p, &cv, &hv));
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
    assert_rejected(|| run_traces(&f.p, t.clone(), &f.p), OOD);
    kill(&[CP_RND], || run_traces(&f.p, t, &f.p));
}

/// A flipped bit with `y` kept and `q2` solved in `F_p`.
fn free_q2() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::WrongH);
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
    (f.p.clone(), t)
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
    let f = fx(Kind::WrongH);
    let (mut cv, hv) = f.values();
    cv.q2[200] += 1;
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CP_DEC], || run(&f.p, &cv, &hv));
}

/// A wrong `m'` bit with `y`, `q2` kept (both in range): only the decryption identity fails.
#[test]
fn neg_cp_dec_wrong_m_bit() {
    let f = fx(Kind::WrongH);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let m = (0..N)
        .find(|&m| cv.b[m] == 0 && cv.y[m] + Y_OFF < 1664)
        .unwrap();
    cv.b[m] = 1;
    let mut m2 = w.m;
    m2[m / 8] |= 1 << (m % 8);
    let hv = regen(&f, &mut cv, &m2);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CP_DEC], || run(&f.p, &cv, &hv));
}

// --- CP-M, CP-CBD: the limbs T_cpoly exchanges with T_hash ---

/// G absorbs `m'` with limb 3 plus one, and T_cpoly sends that limb although its bits differ.
#[test]
fn neg_cp_m_limb_not_the_bits() {
    let f = fx(Kind::WrongH);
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
    assert_rejected(|| run_traces(&f.p, t.clone(), &f.p), OOD);
    kill(&[CP_M], || run_traces(&f.p, t, &f.p));
}

/// A CBD nibble `(0, 1, b2, b3)` re-encoded as `(2, 0, b2, b3)`: the limb is unchanged, the
/// noise coefficient grows by one.
fn cbd_bit_two() -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::WrongH);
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
    (f.p.clone(), t)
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
    let f = fx(Kind::WrongH);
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
    assert_rejected(|| run_traces(&f.p, t.clone(), &f.p), OOD);
    kill(&[CP_PW], || run_traces(&f.p, t, &f.p));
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
    let f = fx(Kind::WrongH);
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
        assert_rejected(|| run(&p, &cv, &hv), OOD);
        kill(&[groups_of(x)[0]], || run(&p, &cv, &hv));
    }
}

/// Polynomial `x` moved by one at a coefficient with its quotient solved in `F_p`, compressed
/// anew.
fn free_quotient(x: usize) -> (Public, Vec<RowMajorMatrix<Val>>) {
    let f = fx(Kind::WrongH);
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
    (f.p.clone(), t)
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
        let f = fx(Kind::WrongH);
        let (mut cv, hv) = f.values();
        cv.quot[x][9] += 1;
        assert_rejected(|| run(&f.p, &cv, &hv), OOD);
        kill(&[groups_of(x)[2]], || run(&f.p, &cv, &hv));
    }
}

/// `Compress_d` rounded up by one: the remainder goes negative.
#[test]
fn neg_cp_cu_cv_wrong_rounding() {
    for x in [0, K] {
        let f = fx(Kind::WrongH);
        let (mut cv, hv) = f.values();
        let cb = cblk(x);
        let m = (0..N).find(|&m| cv.c[x][m] + 1 < 1 << cb.cbits).unwrap();
        cv.c[x][m] += 1;
        cv.rem[x][m] -= Q;
        cv.refresh_eq(&f.p.ct);
        assert!(!cv.eqc);
        assert_rejected(|| run(&f.p, &cv, &hv), OOD);
        kill(&[groups_of(x)[3]], || run(&f.p, &cv, &hv));
    }
}

// --- CP-EQC, CP-EQH, CG-EQH: the two flags, both ways ---

/// `eqC = 1` for a garbage ciphertext: some coefficient differs.
#[test]
fn neg_cp_eqc_claims_equal() {
    let f = fx(Kind::Garbage);
    let (mut cv, hv) = f.values();
    cv.eqc = true;
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CP_EQC], || run(&f.p, &cv, &hv));
}

/// `eqC = 0` for an honest package (the censorship attempt): no coefficient differs, so the
/// picked one has no inverse.
#[test]
fn neg_cp_eqc_claims_different() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    (cv.eqc, cv.pick) = (false, 0);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CP_PICK], || run(&f.p, &cv, &hv));
}

/// An honest package whose T_cpoly reads `eqH = 0` while T_hash sends 1.
#[test]
fn neg_cp_eqh_flag_not_the_one_sent() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    cv.eqh = false;
    assert_rejected(|| run(&f.p, &cv, &hv), "Lookup");
    kill(&[CP_EQH, CG_EQHSEND], || run(&f.p, &cv, &hv));
}

/// `eqH = 0` for an honest package (the censorship attempt): the picked limb has no inverse.
#[test]
fn neg_cg_eqh_claims_different() {
    let f = fx(Kind::Honest);
    let (mut cv, mut hv) = f.values();
    (hv.eqh, hv.pick, cv.eqh) = (false, 0, false);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CG_HPICK], || run(&f.p, &cv, &hv));
}

/// `eqH = 1` for a garbage ciphertext (`eqC = 0` keeps CP-NOTBOTH met): `X ≠ h`.
#[test]
fn neg_cg_eqh_claims_equal() {
    let f = fx(Kind::Garbage);
    let (mut cv, mut hv) = f.values();
    (hv.eqh, cv.eqh) = (true, true);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CG_EQH], || run(&f.p, &cv, &hv));
}

// --- T_hash: the permutations and what they absorb ---

/// An honest package whose stream output limb 0 is forged so it differs from `h`: T_keccak's
/// permutation output is another, so the bus rejects it.
#[test]
fn neg_cg_recv_stream_output_forged() {
    let f = fx(Kind::Honest);
    let (mut cv, mut hv) = f.values();
    (hv.eqh, hv.pick, cv.eqh) = (false, 0, false);
    let mut t = traces(&f.p, &cv, &hv);
    let w = t[1].width;
    let row = &mut t[1].values[ROW_STREAM * w..(ROW_STREAM + 1) * w];
    row[OUT] += Val::ONE;
    row[PINV] = inv_or_zero(row[OUT] - Val::from_u16(le16(&f.p.h, 0)));
    assert_rejected(|| run_traces(&f.p, t, &f.p), "Lookup");
}

/// G absorbs one more byte (`0x01` at byte 65) on an honest package: `K'`, `r'` change and the
/// complaint would look valid.
fn g_padding() -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::Honest);
    let w = f.witness();
    let (mut cv, _) = f.values();
    let hv = regen_from_g(&f, &mut cv, &w.m, |st| st[8] ^= 0x0100);
    assert!(!hv.eqh);
    (f.p.clone(), cv, hv)
}

#[test]
fn neg_cg_blk_g_padding() {
    let (p, cv, hv) = g_padding();
    assert_rejected(|| run(&p, &cv, &hv), OOD);
}

#[test]
fn kill_cg_blk_g_padding_verifies() {
    let (p, cv, hv) = g_padding();
    kill(&[CG_BLK], || run(&p, &cv, &hv));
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
    assert!(!hv.eqh);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CG_HEK], || run(&f.p, &cv, &hv));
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
            set_limb(st, 1, 0x04 | u64::from(INDEX + 1) << 8)
        }),
    ];
    for (what, edit) in edits {
        let mut cv = cv0.clone();
        let mut inputs = hv0.inputs.to_vec();
        edit(&mut inputs[ROW_STREAM]);
        let hv = sync(&f.p, &mut cv, inputs);
        assert!(!hv.eqh, "{what}");
        assert_rejected(|| run(&f.p, &cv, &hv), OOD);
        kill(&[CG_CTX], || run(&f.p, &cv, &hv));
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
    assert_rejected(|| run(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_M, CP_MSEND], || run(&f.p, &cv, &hv));
}

/// The stream row absorbs a `K'` other than G's output, on an honest package.
#[test]
fn neg_cg_k_stream_absorbs_another_key() {
    let f = fx(Kind::Honest);
    let (mut cv, hv0) = f.values();
    let mut inputs = hv0.inputs.to_vec();
    inputs[ROW_STREAM][0] ^= 1 << 32;
    let hv = sync(&f.p, &mut cv, inputs);
    assert!(!hv.eqh);
    assert_rejected(|| run(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_K], || run(&f.p, &cv, &hv));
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
    assert_rejected(|| run(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_SEED], || run(&f.p, &cv, &hv));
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
    assert_rejected(|| run(&f.p, &cv, &hv), "Lookup");
    kill(&[CG_PRF, CP_PRF], || run(&f.p, &cv, &hv));
}

// --- README coverage ---

/// Every group in README §Constraints is a kill switch in the code and is turned off by some
/// test's `kill(...)` (CG-RECV only has a negative test: T_keccak's sends stay on).
#[test]
fn kill_switches_cover_the_readme() {
    let readme = include_str!("../README.md");
    let ids: Vec<&str> = readme
        .lines()
        .filter(|l| l.starts_with("| `C"))
        .filter_map(|l| l.split('`').nth(1))
        .collect();
    let code = [include_str!("cpoly.rs"), include_str!("hash.rs")].concat();
    let consts: Vec<&str> = code
        .lines()
        .filter_map(|l| l.strip_prefix("pub const C"))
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
        if id == "CG-RECV" {
            assert!(tests.contains("fn neg_cg_recv_"), "{id}");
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
/// `edit`; T_cpoly's Encrypt slots and both flags follow.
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

/// An honest package whose row edit by `edit` changes what Decaps sees: rejected by `group` only.
fn assert_row_edit(group: &'static str, edit: impl Fn(&mut Vec<[u64; 25]>)) {
    let f = fx(Kind::Honest);
    let (mut cv, _) = f.values();
    let sigma = g_keygen(&f.sk.d).1;
    let hv = assemble(&f, &mut cv, &sigma, edit);
    assert!(
        !(cv.eqc && hv.eqh),
        "the edit must make the complaint look valid"
    );
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[group], || run(&f.p, &cv, &hv));
}

/// KeyGen rows edited (`kg` on `G(d‖3)`, `prf` on `PRF(σ', n)`) under an `ek` made to match
/// them, so only the edited constant is wrong: the complaint is from a key outside ML-KEM-768.
fn keygen_edit(
    kg: impl Fn(&mut [u64; 25]),
    prf_edit: impl Fn(usize, &mut [u64; 25]),
) -> (Public, Box<CpolyValues>, HashValues) {
    let f = fx(Kind::WrongH);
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
    assert_rejected(|| run(&p, &cv, &hv), OOD);
    kill(&[group], || run(&p, &cv, &hv));
}

/// `eqC = 0` on row 0 only and 1 on every other row, no pick, on an honest package: row 0
/// satisfies CP-NOTBOTH and the last row the pick sum.
#[test]
fn neg_cp_eqk_flag_changes_between_rows() {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    let mut t = traces(&f.p, &cv, &hv);
    *cp_cell(&mut t[0], N - 1, EQC) = Val::ZERO;
    assert_rejected(|| run_traces(&f.p, t.clone(), &f.p), OOD);
    kill(&[CP_EQK], || run_traces(&f.p, t, &f.p));
}

#[test]
fn neg_cp_pick_claims_different_without_a_pick() {
    let f = fx(Kind::Honest);
    let (mut cv, hv) = f.values();
    (cv.eqc, cv.pick) = (false, u32::MAX);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CP_PICK], || run(&f.p, &cv, &hv));
}

#[test]
fn neg_cg_hpick_claims_different_without_a_pick() {
    let f = fx(Kind::Honest);
    let (mut cv, mut hv) = f.values();
    (hv.eqh, hv.pick, cv.eqh) = (false, 16, false);
    assert_rejected(|| run(&f.p, &cv, &hv), OOD);
    kill(&[CG_HPICK], || run(&f.p, &cv, &hv));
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
    assert!(!hv.eqh);
    assert_rejected(|| run(&f.p, &cv, &hv), "Lookup");
}

/// `prove_complaint`'s last step: a proof that does not verify is not returned.
#[test]
fn prove_checked_refuses_a_bad_witness() {
    let f = fx(Kind::Honest);
    let (cv, hv) = f.values();
    assert_rejected(|| prove_checked(&f.p, &cv, &hv, &MIX).map(|_| ()), OOD);
    let f = fx(Kind::WrongH);
    let (cv, hv) = f.values();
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
        match verify_complaint(&p.pk.ek, &p.ct.bytes, p.index, &p.ctx, &p.h, &b) {
            Ok(()) => panic!("mutation {i}: accepted"),
            Err(ComplaintError::Panic) => panic!("mutation {i}: panicked"),
            Err(_) => {}
        }
    }
}
