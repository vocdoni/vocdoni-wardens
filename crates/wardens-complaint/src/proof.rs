//! The complaint protocol: `prove_complaint` (the warden) and `verify_complaint` (anyone). The
//! verifier builds every table, constant and preprocessed column from the public side alone
//! (`ek`, `ct`, `i`, ctx, the claim), never from the proof.

use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex};

use p3_batch_stark::{BatchProof, CommonData, ProverData};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use wardens_circuit::blind::{RING_MAIN, RingValues, ring_hides};
use wardens_circuit::bounded::BoundedError;
use wardens_circuit::config::{Config, ConfigError, FriProfile, P16, ProverConfig, PublicConfig};
use wardens_circuit::stark::{self, StarkError};
use wardens_circuit::wire::take_proof_body;
use wardens_crypto::KemSeed;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Val;
use crate::cpoly::{CpolyAir, CpolyValues, fill_cpoly};
use crate::hash::{Absorbed, HashAir, HashValues, PERMS, fill_hash, perm_inputs};
use crate::keccak::{KeccakTable, fill_keccak};
use crate::native::{
    Ciphertext, KEY_PRFS, NativeError, PRF_CALLS, PRF_LEN, PublicKey, SLOTS, SecretKey, decrypt, g,
    g_keygen, prf, stream_seed,
};
use crate::table::{CplTable, fill_ring};

/// A complaint proof's version byte with the FRI profile and batch PoW it fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComplaintProfile {
    pub version: u8,
    pub fri: FriProfile,
    pub batch_pow_bits: usize,
}

impl ComplaintProfile {
    /// The verifier's config; no proof or policy chooses it.
    pub fn public_config(&self) -> PublicConfig {
        PublicConfig::with_fri(self.fri, self.batch_pow_bits)
    }
}

/// The complaint proof: blowup 32, 4-to-1 folding to 16 coefficients, caps of 32 digests, 36
/// queries and PoW of 20 (query), 8 (commit) and 20 (batch) bits, the cheapest P32x4 setting with
/// 100 proven bits under DKT26 and both BCHKS25 readings (`complaint_keeps_100_bits`).
pub const COMPLAINT: ComplaintProfile = ComplaintProfile {
    version: COMPLAINT_PROOF_VERSION,
    fri: P32X4,
    batch_pow_bits: 20,
};
/// The P32x4 complaint profile, of `0xB6 0xC6` elections too.
const P32X4: FriProfile = FriProfile {
    name: "P32x4",
    log_blowup: 5,
    num_queries: 36,
    query_pow_bits: 20,
    commit_pow_bits: 8,
    cap_height: 5,
    log_final_poly_len: 4,
    max_log_arity: 2,
};
/// Complaints of earlier elections, in `LEGACY_COMPLAINT_PROOF_VERSIONS` order: P16 with 45
/// queries and a 14-bit batch PoW at `0xC5` (100.48 proven bits under DKT26 only), and P64x4 with
/// 30 queries and PoW 20 / 9 / 21 at `0xC7`. Verified by auditors, never made.
pub const LEGACY_COMPLAINTS: [ComplaintProfile; 2] = [
    ComplaintProfile {
        version: LEGACY_COMPLAINT_PROOF_VERSIONS[0],
        fri: FriProfile {
            num_queries: 45,
            ..P16
        },
        batch_pow_bits: 14,
    },
    ComplaintProfile {
        version: LEGACY_COMPLAINT_PROOF_VERSIONS[1],
        fri: FriProfile {
            name: "P64x4",
            log_blowup: 6,
            num_queries: 30,
            query_pow_bits: 20,
            commit_pow_bits: 9,
            cap_height: 5,
            log_final_poly_len: 4,
            max_log_arity: 2,
        },
        batch_pow_bits: 21,
    },
];
/// Never a ballot (`0x0x`, `0x1x`, `0xBx`) version. `0x63`, `0x64` and `0xC4` are reserved,
/// never reused.
pub const COMPLAINT_PROOF_VERSION: u8 = 0xC6;
pub const LEGACY_COMPLAINT_PROOF_VERSIONS: [u8; 2] = [0xC5, 0xC7];
// The ballot rules digest names these versions; earlier elections' rules the legacy ones, and
// `0xB6 0xC6` elections the current one.
const _: () = assert!(
    COMPLAINT_PROOF_VERSION == wardens_ballot::params::PROOF_SUITE[1]
        && COMPLAINT_PROOF_VERSION == wardens_ballot::params::LEGACY_PROOF_SUITES[2][1]
);
const _: () = assert!(
    LEGACY_COMPLAINT_PROOF_VERSIONS[0] == wardens_ballot::params::LEGACY_PROOF_SUITES[1][1]
        && LEGACY_COMPLAINT_PROOF_VERSIONS[1] == wardens_ballot::params::LEGACY_PROOF_SUITES[3][1]
);
// p3-challenger asserts `bits < usize::BITS`, which is 32 in the browser (wasm32).
const _: () = {
    let both = [COMPLAINT, LEGACY_COMPLAINTS[0], LEGACY_COMPLAINTS[1]];
    let mut k = 0;
    while k < both.len() {
        let p = both[k];
        assert!(p.batch_pow_bits < 32 && p.fri.query_pow_bits < 32 && p.fri.commit_pow_bits < 32);
        k += 1;
    }
};
/// What `verify_complaint` takes: the current profile only.
pub const CURRENT: &[ComplaintProfile] = &[COMPLAINT];
/// A complaint proof is about 2.0 MB, 1.7 MB at `0xC7` and 2.44 MB at `0xC5` (README
/// §Measurements); the blob cap is this plus the claim.
pub const MAX_COMPLAINT_PROOF_BYTES: usize = 4 << 20;
/// Proofs drawn before giving up on a base-field LogUp `beta` (circuit STATEMENT.md §BLIND).
const PROVE_ATTEMPTS: usize = 3;

#[derive(Debug, thiserror::Error)]
pub enum ComplaintError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error("warden index 0")]
    Index,
    #[error("the witness does not fit the statement's ranges")]
    Witness,
    #[error(transparent)]
    Stark(#[from] StarkError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("proof encoding: {0}")]
    Postcard(postcard::Error),
    #[error("proof bytes: {0}")]
    Wire(&'static str),
    #[error("lookup challenge in the base field: the blind ring would not hide the terminals")]
    BaseFieldChallenge,
    #[error("the verifier panicked")]
    Panic,
}

pub fn public_config() -> PublicConfig {
    COMPLAINT.public_config()
}

/// What a complaint proves about warden `i`'s FIPS 203 decapsulation of `ct` (README §Relation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// `ct` re-encrypts, and the seed is `SHAKE256(76 02 06 i || K' || ctx)[0..32]`.
    Seed([u8; 32]),
    /// `ct` does not re-encrypt: Decaps rejects it implicitly.
    Malformed,
}

impl Claim {
    /// The statement digest's claim byte. The wardens blob has its own outer tags (`0x03`,
    /// `0x04`), which carry the ciphertext too (SPEC.md "Complaint proving").
    pub fn tag(&self) -> u8 {
        match self {
            Claim::Seed(_) => 0x01,
            Claim::Malformed => 0x02,
        }
    }

    /// The claimed seed, zero for a malformed claim.
    pub fn seed(&self) -> [u8; 32] {
        match self {
            Claim::Seed(s) => *s,
            Claim::Malformed => [0; 32],
        }
    }
}

/// The public side of one complaint, as the verifier rebuilds it from the trusted key set, the
/// logged package and the published claim.
#[derive(Clone, Debug)]
pub struct Public {
    pub pk: PublicKey,
    pub ct: Ciphertext,
    pub index: u8,
    pub ctx: [u8; 32],
    pub claim: Claim,
}

impl Public {
    /// Refuses an `ek` failing the FIPS 203 checks, a ciphertext of the wrong length or index 0.
    pub fn new(
        ek: &[u8],
        ct: &[u8],
        index: u8,
        ctx: &[u8; 32],
        claim: &Claim,
    ) -> Result<Self, ComplaintError> {
        if index == 0 {
            return Err(ComplaintError::Index);
        }
        Ok(Self {
            pk: PublicKey::from_bytes(ek)?,
            ct: Ciphertext::from_bytes(ct)?,
            index,
            ctx: *ctx,
            claim: claim.clone(),
        })
    }

    /// BLAKE3 of every public input under the `complaint-seed-statement` tag, current version.
    pub fn digest(&self) -> [u8; 32] {
        self.digest_at(COMPLAINT_PROOF_VERSION)
    }

    /// [`Public::digest`] under proof version `version`, which it binds.
    pub fn digest_at(&self, version: u8) -> [u8; 32] {
        wardens_crypto::h(
            wardens_protocol::tags::hash::COMPLAINT_SEED_STATEMENT,
            &[
                &[version, self.claim.tag()],
                &self.pk.ek,
                &self.ct.bytes,
                &[self.index],
                &self.ctx,
                &self.claim.seed(),
            ],
        )
    }

    pub(crate) fn hash_air(&self) -> HashAir {
        HashAir {
            rho: self.pk.rho,
            h_ek: self.pk.h_ek,
            index: self.index,
            ctx: self.ctx,
            seed: match &self.claim {
                Claim::Seed(s) => Some(*s),
                Claim::Malformed => None,
            },
        }
    }
}

/// Every private value of a complaint: KeyGen's `d`, `σ`, then `m'`, `K'`, `r'` and the PRF
/// outputs of all CBD slots, computed unconditionally whatever the ciphertext.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Witness {
    pub sk: SecretKey,
    pub sigma: [u8; 32],
    pub m: [u8; 32],
    pub kp: [u8; 32],
    pub rp: [u8; 32],
    pub prf: [[u8; PRF_LEN]; SLOTS],
}

impl Witness {
    /// Filled in place, so the secrets have one copy, wiped on drop.
    pub(crate) fn new(p: &Public, sk: SecretKey) -> Self {
        let mut w = Self {
            sk,
            sigma: [0; 32],
            m: [0; 32],
            kp: [0; 32],
            rp: [0; 32],
            prf: [[0; PRF_LEN]; SLOTS],
        };
        let kg = Zeroizing::new(g_keygen(&w.sk.d));
        w.sigma = kg.1;
        w.m = decrypt(&w.sk, &p.ct);
        let gm = Zeroizing::new(g(&w.m, &p.pk.h_ek));
        (w.kp, w.rp) = *gm;
        for (n, out) in w.prf.iter_mut().enumerate() {
            *out = if n < PRF_CALLS {
                prf(&w.rp, n as u8)
            } else {
                prf(&w.sigma, (n - PRF_CALLS) as u8)
            };
        }
        w
    }

    /// The values both private tables are filled from.
    pub(crate) fn values(&self, p: &Public) -> (Box<CpolyValues>, HashValues) {
        let air = p.hash_air();
        let abs = Absorbed {
            d: &self.sk.d,
            sigma: &self.sigma,
            m: &self.m,
            r: &self.rp,
            k: &self.kp,
        };
        let hv = HashValues {
            inputs: perm_inputs(&air, &abs),
        };
        let cv = CpolyValues::new(&p.pk, &p.ct, &self.prf);
        (cv, hv)
    }
}

const _: () = assert!(SLOTS == PRF_CALLS + KEY_PRFS);

/// The tables, heights and public values of a complaint, from its public side alone, under one
/// profile.
pub struct Statement {
    cpoly: CpolyAir,
    pub tables: Vec<CplTable>,
    pub heights: Vec<usize>,
    pub pvs: Vec<Vec<Val>>,
    pub profile: ComplaintProfile,
    /// The statement digest under the profile's version.
    pub digest: [u8; 32],
}

impl Statement {
    /// Under the current profile.
    pub fn new(p: &Public) -> Result<Self, ComplaintError> {
        Self::with_profile(p, COMPLAINT)
    }

    pub fn with_profile(p: &Public, profile: ComplaintProfile) -> Result<Self, ComplaintError> {
        let keccak = KeccakTable::new(PERMS).map_err(|_| ComplaintError::Witness)?;
        let seed_claim = matches!(p.claim, Claim::Seed(_));
        let cpoly = CpolyAir::new(&p.pk, &p.ct, seed_claim);
        let tables = vec![
            CplTable::Cpoly(cpoly.clone()),
            CplTable::Hash(p.hash_air()),
            CplTable::Keccak(keccak),
        ];
        let heights = tables.iter().map(CplTable::height).collect();
        let digest = p.digest_at(profile.version);
        let words = digest
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| Val::from_u32(u32::from_le_bytes(*w)))
            .collect();
        Ok(Self {
            cpoly,
            tables,
            heights,
            pvs: vec![words, vec![], vec![]],
            profile,
            digest,
        })
    }

    pub fn cpoly(&self) -> &CpolyAir {
        &self.cpoly
    }

    /// Full-width traces of the three tables (ring columns zero).
    pub(crate) fn traces(&self, cv: &CpolyValues, hv: &HashValues) -> Vec<RowMajorMatrix<Val>> {
        vec![
            fill_cpoly(self.cpoly(), cv, RING_MAIN),
            fill_hash(hv, RING_MAIN),
            fill_keccak(&hv.inputs, self.heights[2]),
        ]
    }

    /// Preprocessed commitment, public config only.
    pub fn setup(&self) -> Result<ProverData<Config>, ComplaintError> {
        let cfg = self.profile.public_config();
        Ok(stark::setup(&cfg, &self.tables, &self.heights)?)
    }

    /// Proves `traces` with ring pairs and salts hedged with `mix`; no native check, the STARK
    /// alone decides. A proof whose LogUp `beta` lies in `F_p` is discarded (§BLIND).
    pub(crate) fn prove(
        &self,
        pd: &ProverData<Config>,
        traces: &mut [RowMajorMatrix<Val>],
        mix: &[u8; 32],
    ) -> Result<BatchProof<Config>, ComplaintError> {
        let public = self.profile.public_config();
        for _ in 0..PROVE_ATTEMPTS {
            let rho = RingValues::hedged(self.tables.len(), mix)?;
            fill_ring(&self.tables, traces, &rho);
            let (fri, pow) = (self.profile.fri, self.profile.batch_pow_bits);
            let cfg = ProverConfig::hedged_with_fri(fri, pow, mix)?;
            let proof = stark::prove(&cfg, pd, &self.tables, traces, &self.pvs)?;
            if ring_hides(&public, &self.tables, &self.pvs, &proof, &pd.common) {
                return Ok(proof);
            }
        }
        Err(ComplaintError::BaseFieldChallenge)
    }

    pub fn verify(
        &self,
        common: &CommonData<Config>,
        proof: &BatchProof<Config>,
    ) -> Result<(), ComplaintError> {
        let public = self.profile.public_config();
        stark::verify(
            &public,
            common,
            &self.tables,
            &self.heights,
            proof,
            &self.pvs,
        )?;
        if !ring_hides(&public, &self.tables, &self.pvs, proof, common) {
            return Err(ComplaintError::BaseFieldChallenge);
        }
        Ok(())
    }
}

/// The hedge of the prover's randomness: the seed and the statement, never public data alone.
fn hedge_mix(seed: &KemSeed, p: &Public) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(wardens_crypto::h_secret(
        wardens_protocol::tags::hash::COMPLAINT_HEDGE,
        &[seed.as_bytes(), &p.digest()],
    ))
}

/// Warden `index`'s claim about `ct` under `ctx` and its proof: the seed of its decapsulated key
/// when `ct` re-encrypts, else `Malformed`. Publishing a seed reveals the opening it expands to,
/// so the caller publishes a seed claim only when that seed does not open the commitment.
pub fn prove_complaint(
    seed: &KemSeed,
    ek: &[u8],
    ct: &[u8],
    index: u8,
    ctx: &[u8; 32],
) -> Result<(Claim, Vec<u8>), ComplaintError> {
    let mut p = Public::new(ek, ct, index, ctx, &Claim::Malformed)?;
    let sk = SecretKey::from_seed(seed, &p.pk)?;
    let w = Witness::new(&p, sk);
    let (cv, hv) = w.values(&p);
    let claimed = Zeroizing::new(stream_seed(&w.kp, ctx, index));
    drop(w);
    // Whether `ct` re-encrypts is public once claimed, so only this branch depends on it.
    if cv.eqc {
        p.claim = Claim::Seed(*claimed);
    }
    if !cv.in_range() {
        return Err(ComplaintError::Witness);
    }
    let proof = prove_checked(&p, &cv, &hv, &hedge_mix(seed, &p))?;
    Ok((p.claim, proof))
}

/// Proves the values and verifies the proof before returning it, so a witness or circuit bug
/// surfaces at the warden, not as a rejected complaint.
pub(crate) fn prove_checked(
    p: &Public,
    cv: &CpolyValues,
    hv: &HashValues,
    mix: &[u8; 32],
) -> Result<Vec<u8>, ComplaintError> {
    let st = Statement::new(p)?;
    let pd = st.setup()?;
    let mut traces = st.traces(cv, hv);
    let proof = st.prove(&pd, &mut traces, mix);
    for t in &mut traces {
        t.values.fill(Val::ZERO);
    }
    let bytes = encode_proof_as(&st.profile, &proof?)?;
    st.verify(&pd.common, &decode_proof_as(&bytes, &[st.profile])?.1)?;
    Ok(bytes)
}

/// Verifies untrusted complaint `proof` bytes of `claim` against the public side, of the current
/// version only (hubs and wardens); never panics.
pub fn verify_complaint(
    ek: &[u8],
    ct: &[u8],
    index: u8,
    ctx: &[u8; 32],
    claim: &Claim,
    proof: &[u8],
) -> Result<(), ComplaintError> {
    verify_complaint_in(CURRENT, ek, ct, index, ctx, claim, proof)
}

/// [`verify_complaint`] for an election of proof suite `suite`, read from its policy bound to its
/// signed `ballot_rules` (`StarkElectionParams::suite`): only the complaint profile the suite
/// names, so an earlier election's `0xC5` or `0xC7` complaints verify and a new election refuses
/// them.
#[allow(clippy::too_many_arguments)]
pub fn verify_complaint_of_suite(
    suite: [u8; 2],
    ek: &[u8],
    ct: &[u8],
    index: u8,
    ctx: &[u8; 32],
    claim: &Claim,
    proof: &[u8],
) -> Result<(), ComplaintError> {
    let profile = ([COMPLAINT].into_iter().chain(LEGACY_COMPLAINTS))
        .find(|p| p.version == suite[1])
        .ok_or(ComplaintError::Wire("unsupported suite"))?;
    verify_complaint_in(&[profile], ek, ct, index, ctx, claim, proof)
}

fn verify_complaint_in(
    profiles: &[ComplaintProfile],
    ek: &[u8],
    ct: &[u8],
    index: u8,
    ctx: &[u8; 32],
    claim: &Claim,
    proof: &[u8],
) -> Result<(), ComplaintError> {
    catch_unwind(AssertUnwindSafe(|| {
        let p = Public::new(ek, ct, index, ctx, claim)?;
        verify_public_in(&p, proof, profiles)
    }))
    .unwrap_or(Err(ComplaintError::Panic))
}

/// Verified statements kept per process, each with the preprocessed commitment and lookups its
/// setup derived (15 of the 26 ms of a check). A hub or SDK re-checks the same complaint at
/// upload, at each Ready and in each audit.
const SETUP_CACHE: usize = 32;

type SetupCache = VecDeque<([u8; 32], Arc<CommonData<Config>>)>;

static SETUPS: Mutex<SetupCache> = Mutex::new(VecDeque::new());

fn cache() -> std::sync::MutexGuard<'static, SetupCache> {
    SETUPS.lock().unwrap_or_else(|e| e.into_inner())
}

/// The setup of `st`, from the cache of a statement that already verified. The key is the
/// statement digest, which covers every public input and the version; only a verified proof
/// fills the cache, so a flood of bad proofs evicts nothing.
fn verify_cached(st: &Statement, proof: &BatchProof<Config>) -> Result<(), ComplaintError> {
    #[cfg(test)]
    if crate::groups::any_disabled() {
        return st.verify(&st.setup()?.common, proof);
    }
    let key = st.digest;
    let hit = cache()
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, c)| c.clone());
    if let Some(c) = hit {
        return st.verify(&c, proof);
    }
    let c = Arc::new(st.setup()?.common);
    st.verify(&c, proof)?;
    let mut q = cache();
    if q.len() == SETUP_CACHE {
        q.pop_front();
    }
    q.push_back((key, c));
    Ok(())
}

#[cfg(test)]
pub(crate) fn verify_public(p: &Public, proof: &[u8]) -> Result<(), ComplaintError> {
    verify_public_in(p, proof, CURRENT)
}

pub(crate) fn verify_public_in(
    p: &Public,
    proof: &[u8],
    profiles: &[ComplaintProfile],
) -> Result<(), ComplaintError> {
    let (profile, proof) = decode_proof_as(proof, profiles)?;
    verify_cached(&Statement::with_profile(p, profile)?, &proof)
}

#[cfg(test)]
pub(crate) fn cached(p: &Public) -> Option<Arc<CommonData<Config>>> {
    let key = p.digest();
    cache()
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, c)| c.clone())
}

/// `COMPLAINT_PROOF_VERSION || postcard(proof)`.
pub fn encode_proof(p: &BatchProof<Config>) -> Result<Vec<u8>, ComplaintError> {
    encode_proof_as(&COMPLAINT, p)
}

pub(crate) fn encode_proof_as(
    profile: &ComplaintProfile,
    p: &BatchProof<Config>,
) -> Result<Vec<u8>, ComplaintError> {
    let mut out = vec![profile.version];
    out.extend_from_slice(&postcard::to_allocvec(p).map_err(ComplaintError::Postcard)?);
    if out.len() > MAX_COMPLAINT_PROOF_BYTES {
        return Err(ComplaintError::Wire("over the size cap"));
    }
    Ok(out)
}

/// Strict decoding of a current proof: [`decode_proof_as`] with [`CURRENT`].
pub fn decode_proof(bytes: &[u8]) -> Result<BatchProof<Config>, ComplaintError> {
    Ok(decode_proof_as(bytes, CURRENT)?.1)
}

/// Strict decoding: size cap first, then a version of `profiles`, no trailing bytes, the proof's
/// own encoding, exactly the profile's cap digests per commitment (p3 ignores any past them).
pub fn decode_proof_as(
    bytes: &[u8],
    profiles: &[ComplaintProfile],
) -> Result<(ComplaintProfile, BatchProof<Config>), ComplaintError> {
    if bytes.len() > MAX_COMPLAINT_PROOF_BYTES {
        return Err(ComplaintError::Wire("over the size cap"));
    }
    let found = bytes
        .split_first()
        .map(|(v, body)| (profiles.iter().find(|p| p.version == *v), body));
    match found {
        Some((Some(&profile), body)) => {
            let (proof, rest) = take_proof_body(body).map_err(|e| match e {
                BoundedError::Budget => ComplaintError::Wire("over the decode memory bound"),
                BoundedError::Postcard(e) => ComplaintError::Postcard(e),
            })?;
            if !rest.is_empty() {
                return Err(ComplaintError::Wire("trailing bytes"));
            }
            if postcard::serialize_with_flavor(&proof, wardens_circuit::wire::Exact::new(body))
                != Ok(true)
            {
                return Err(ComplaintError::Wire("non-canonical encoding"));
            }
            let digests = 1 << profile.fri.cap_height;
            if wardens_circuit::wire::check_proof_caps(&proof, digests).is_err() {
                return Err(ComplaintError::Wire(
                    "a commitment is not the profile's cap",
                ));
            }
            Ok((profile, proof))
        }
        Some(_) => Err(ComplaintError::Wire("unsupported version")),
        None => Err(ComplaintError::Wire("empty")),
    }
}
