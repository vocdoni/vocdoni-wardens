//! CanonicalPackage v7: build (voter), parse (hub, warden), check (warden) (D4). The header binds
//! the voter's eligibility weight and signed cast time; each warden's slot holds its ML-KEM
//! ciphertext and a lattice commitment to its shares, whose opening seed derives from the
//! encapsulated key.
use core::ops::Range;

use rand_core::{CryptoRng, Infallible, TryCryptoRng, TryRng};
use serde::{Deserialize, Serialize};
use wardens_crypto::lattice::{
    Commitment, LatticeError, Matrix, Opening, T0_BYTES, check, commit, expand_r, kat_digest,
};
use wardens_crypto::{
    CT_LEN, Ciphertext, Digest, Fp, KemDecapsKey, KemSeed, UserSigningKey, ballot_ctx, h,
    lattice_seed, share_with_coeffs,
};
use zeroize::Zeroizing;

use crate::ceremony::VerifiedKeySet;
use crate::encoding::{Reader, Writer};
use crate::error::{DecodeError, OpenError, PackageError};
use crate::params::{ElectionParams, Eligibility, MAX_CENSUS_WEIGHT, PARAMS_VERSION};
use crate::tags::{hash as ht, sig as st};
use crate::{ElectionId, VoterId};

/// Packages with a voter-signed `cast_at`; parse refuses any other version.
pub const PACKAGE_VERSION: u8 = 7;
/// `version (1) || election_id (32) || voter_id (32) || nonce (32) || weight u64 LE (8) ||
/// cast_at u64 LE (8)`.
pub const HEADER_LEN: usize = 113;
/// Bytes of the header nonce.
const NONCE_RANGE: Range<usize> = 65..97;
/// Bytes of the header `cast_at` (unix seconds, little endian).
pub const CAST_AT_RANGE: Range<usize> = 105..113;
/// Clock skew allowed between voters, hub and wardens (seconds): `cast_at` may be this far
/// ahead of a checker's clock, or of `end` (SPEC.md "Ballot order").
pub const CLOCK_SKEW: u64 = 300;
/// The envelope format; [`crate::admission`] refuses any other version as `Malformed`.
pub const ENVELOPE_VERSION: u8 = 1;

/// Byte layout of a package for given (nu, nf); all lengths derive from the params.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageLayout {
    pub nu: usize,
    pub nf: usize,
}

impl PackageLayout {
    pub fn new(params: &ElectionParams) -> PackageLayout {
        PackageLayout {
            nu: usize::from(params.nu),
            nf: usize::from(params.num_fields),
        }
    }

    /// `ct_i (1088) || t0_i (10_240) || t1_i (8 nf)`.
    pub fn slot_len(&self) -> usize {
        CT_LEN + T0_BYTES + 8 * self.nf
    }

    /// `HEADER_LEN + nu * slot_len`.
    pub fn len(&self) -> usize {
        HEADER_LEN + self.nu * self.slot_len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    fn slot_start(&self, index: u8) -> Option<usize> {
        let i = usize::from(index).checked_sub(1)?;
        (i < self.nu).then_some(HEADER_LEN + i * self.slot_len())
    }

    /// Bytes of `ct_i`.
    pub fn ct_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index)?;
        Some(start..start + CT_LEN)
    }

    /// Bytes of `t0_i`, NTT form.
    pub fn t0_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index)? + CT_LEN;
        Some(start..start + T0_BYTES)
    }

    /// Bytes of `t1_{i,1..nf}`.
    pub fn t1_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index)? + CT_LEN + T0_BYTES;
        Some(start..start + 8 * self.nf)
    }
}

/// A parsed CanonicalPackage: per warden, in index order, its ciphertext and commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub election_id: ElectionId,
    pub voter_id: VoterId,
    pub nonce: [u8; 32],
    /// The eligibility weight the voter signed: its census weight or its credential's.
    pub weight: u64,
    /// When the voter cast it (unix seconds): a voter's counted package is its highest
    /// `(cast_at, log position)` (SPEC.md "Ballot order").
    pub cast_at: u64,
    pub cts: Vec<Ciphertext>,
    pub commitments: Vec<Commitment>,
}

impl Package {
    /// The bytes [`parse_package`] read this package from; that parse is strict, so this is its
    /// inverse.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(HEADER_LEN);
        w.u8(PACKAGE_VERSION)
            .raw(&self.election_id)
            .raw(&self.voter_id)
            .raw(&self.nonce)
            .u64(self.weight)
            .u64(self.cast_at);
        let mut slot = Vec::new();
        for (ct, c) in self.cts.iter().zip(&self.commitments) {
            slot.clear();
            slot.extend_from_slice(ct.as_bytes());
            c.write(&mut slot);
            w.raw(&slot);
        }
        w.finish()
    }
}

/// `pkgDigest = H("pkg-digest", CanonicalPackage)`.
pub fn pkg_digest(bytes: &[u8]) -> Digest {
    h(ht::PKG_DIGEST, &[bytes])
}

/// The header of a package: what eligibility needs before the body is parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageHeader {
    pub election_id: ElectionId,
    pub voter_id: VoterId,
    pub nonce: [u8; 32],
    pub weight: u64,
    pub cast_at: u64,
}

/// `cast_at` of package bytes long enough to hold a header, unchecked.
pub fn header_cast_at(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(CAST_AT_RANGE)?.try_into().ok()?,
    ))
}

/// The header checks of [`parse_package`] (exact length, [`PACKAGE_VERSION`], the election's id,
/// a weight in `1..=MAX_CENSUS_WEIGHT`) without touching the body, so a cheap refusal does not
/// pay for the full parse. A package is accepted only after [`parse_package`] too.
pub fn parse_header(params: &ElectionParams, bytes: &[u8]) -> Result<PackageHeader, PackageError> {
    let layout = PackageLayout::new(params);
    if bytes.len() != layout.len() {
        return Err(PackageError::Length {
            expected: layout.len(),
            got: bytes.len(),
        });
    }
    let mut r = Reader::new(bytes);
    let version = r.u8()?;
    if version != PACKAGE_VERSION {
        return Err(PackageError::Version(version));
    }
    let election_id: ElectionId = r.array()?;
    if election_id != params.election_id {
        return Err(PackageError::WrongElection);
    }
    let voter_id = r.array()?;
    let nonce = r.array()?;
    let weight = r.u64()?;
    if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
        return Err(DecodeError::InvalidValue("weight").into());
    }
    let cast_at = r.u64()?;
    Ok(PackageHeader {
        election_id,
        voter_id,
        nonce,
        weight,
        cast_at,
    })
}

/// Strict parse: exact length, [`PACKAGE_VERSION`], the election's id, a weight in
/// `1..=MAX_CENSUS_WEIGHT`, canonical field elements.
pub fn parse_package(params: &ElectionParams, bytes: &[u8]) -> Result<Package, PackageError> {
    let layout = PackageLayout::new(params);
    let PackageHeader {
        election_id,
        voter_id,
        nonce,
        weight,
        cast_at,
    } = parse_header(params, bytes)?;
    let mut r = Reader::new(bytes);
    r.take(HEADER_LEN)?;
    let mut cts = Vec::with_capacity(layout.nu);
    let mut commitments = Vec::with_capacity(layout.nu);
    for _ in 0..layout.nu {
        cts.push(Ciphertext::from_slice(r.take(CT_LEN)?)?);
        let c = Commitment::read(r.take(T0_BYTES + 8 * layout.nf)?, layout.nf).map_err(
            |e| match e {
                LatticeError::NonCanonical => DecodeError::NonCanonicalField,
                _ => DecodeError::InvalidValue("commitment"),
            },
        )?;
        commitments.push(c);
    }
    r.finish()?;
    Ok(Package {
        election_id,
        voter_id,
        nonce,
        weight,
        cast_at,
        cts,
        commitments,
    })
}

/// Voter-side secrets a ballot validity proof is built from.
pub struct PackageWitness {
    pub nonce: [u8; 32],
    /// Per field, the theta polynomial coefficients; `coeffs[f][0]` is the vote.
    pub coeffs: Vec<Zeroizing<Vec<Fp>>>,
    /// `seed_i` per warden, in index order.
    pub seeds: Vec<Zeroizing<[u8; 32]>>,
    /// `r_i = ExpandR(seed_i)` per warden, in index order.
    pub r: Vec<Zeroizing<Vec<i8>>>,
}

impl core::fmt::Debug for PackageWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PackageWitness(<redacted>)")
    }
}

/// Voter side (D4 steps 1-4). `votes[f] <= max_value` is enforced client-side only. `matrix` is
/// the election's ([`Matrix::for_election`]); another one gives a package no warden can open.
/// `weight` is the voter's census or credential weight (1 in an unverified election);
/// `cast_at` the voter's clock in unix seconds, in `[start, now + CLOCK_SKEW]` for admission.
pub fn build_package<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    matrix: &Matrix,
    voter_id: &VoterId,
    weight: u64,
    cast_at: u64,
    votes: &[u64],
    rng: &mut R,
) -> Result<Vec<u8>, PackageError> {
    build_package_with_witness(keys, matrix, voter_id, weight, cast_at, votes, rng)
        .map(|(bytes, _)| bytes)
}

/// [`build_package`] that also returns the witness, for a voter that attaches a validity proof.
pub fn build_package_with_witness<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    matrix: &Matrix,
    voter_id: &VoterId,
    weight: u64,
    cast_at: u64,
    votes: &[u64],
    rng: &mut R,
) -> Result<(Vec<u8>, PackageWitness), PackageError> {
    let params = &keys.params;
    let (nu, nf) = (usize::from(params.nu), usize::from(params.num_fields));
    if votes.len() != nf {
        return Err(PackageError::VoteCount);
    }
    if votes.iter().any(|&v| v > params.max_value) {
        return Err(PackageError::VoteOutOfRange);
    }
    // by_warden[i][f] = P_f(i + 1)
    let mut by_warden: Vec<Zeroizing<Vec<Fp>>> = (0..nu)
        .map(|_| Zeroizing::new(Vec::with_capacity(nf)))
        .collect();
    let mut coeffs: Vec<Zeroizing<Vec<Fp>>> = Vec::with_capacity(nf);
    for &v in votes {
        let b = Fp::from_canonical(v).ok_or(PackageError::VoteOutOfRange)?;
        let (c, shares) = share_with_coeffs(b, params.theta, params.nu, rng)?;
        if shares.len() != nu {
            return Err(PackageError::KeyCount);
        }
        for (s, w) in shares.iter().zip(by_warden.iter_mut()) {
            w.push(*s);
        }
        coeffs.push(c);
    }
    let (bytes, seeds, r) =
        build_package_from_shares(keys, matrix, voter_id, weight, cast_at, &by_warden, rng)?;
    let mut nonce = [0u8; 32];
    let at = bytes.get(NONCE_RANGE).ok_or(PackageError::KeyCount)?;
    nonce.copy_from_slice(at);
    let witness = PackageWitness {
        nonce,
        coeffs,
        seeds,
        r,
    };
    Ok((bytes, witness))
}

/// Packages `shares[i][f]`, warden `i + 1`'s share of field `f`, whatever polynomial they lie on:
/// per warden `(ct, K) = Encaps(ek_i)`, `seed_i = lattice_seed(K, ctx, i)`,
/// `r_i = ExpandR(seed_i)` and `commit(matrix, s_i, r_i)`. Returns the bytes, seeds and `r`.
#[allow(clippy::type_complexity)]
pub fn build_package_from_shares<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    matrix: &Matrix,
    voter_id: &VoterId,
    weight: u64,
    cast_at: u64,
    shares: &[Zeroizing<Vec<Fp>>],
    rng: &mut R,
) -> Result<(Vec<u8>, Vec<Zeroizing<[u8; 32]>>, Vec<Zeroizing<Vec<i8>>>), PackageError> {
    let params = &keys.params;
    let layout = PackageLayout::new(params);
    if keys.eks.len() != layout.nu || shares.len() != layout.nu {
        return Err(PackageError::KeyCount);
    }
    if !(1..=MAX_CENSUS_WEIGHT).contains(&weight) {
        return Err(PackageError::Weight);
    }
    if shares.iter().any(|s| s.len() != layout.nf) {
        return Err(PackageError::VoteCount);
    }
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    let ctx = ballot_ctx(&params.election_id, voter_id, &nonce);
    let mut w = Writer::with_capacity(layout.len());
    w.u8(PACKAGE_VERSION)
        .raw(&params.election_id)
        .raw(voter_id)
        .raw(&nonce)
        .u64(weight)
        .u64(cast_at);
    let mut seeds = Vec::with_capacity(layout.nu);
    let mut rs = Vec::with_capacity(layout.nu);
    let mut slot = Vec::with_capacity(layout.slot_len());
    for ((i, ek), s_i) in keys.eks.iter().enumerate().zip(shares) {
        let index = u8::try_from(i + 1).map_err(|_| PackageError::KeyCount)?;
        let (ct, k) = ek.encaps(rng);
        let seed = lattice_seed(&k, &ctx, index);
        let r = expand_r(&seed);
        let c = commit(matrix, s_i, &r).map_err(PackageError::Commitment)?;
        slot.clear();
        slot.extend_from_slice(ct.as_bytes());
        c.write(&mut slot);
        w.raw(&slot);
        seeds.push(seed);
        rs.push(r);
    }
    Ok((w.finish(), seeds, rs))
}

/// Warden side (D4 "Opening"): decapsulate `ct_i` (total), derive `seed_i` and check that the
/// commitment opens under it; the opening holds the shares and `r_i`. A commitment that does not
/// open under the decapsulated seed is [`OpenError::BadTransport`]. `t1` is bound only through
/// `r_i`, so an altered `t1` opens to a shifted share.
pub fn check_share(
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    dk: &KemDecapsKey,
    pkg: &Package,
) -> Result<Opening, OpenError> {
    let i = usize::from(index).checked_sub(1).ok_or(OpenError::Index)?;
    if i >= usize::from(params.nu) {
        return Err(OpenError::Index);
    }
    let ct = pkg.cts.get(i).ok_or(OpenError::Index)?;
    let c = pkg.commitments.get(i).ok_or(OpenError::Index)?;
    let ctx = ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce);
    let seed = lattice_seed(&dk.decaps(ct), &ctx, index);
    check(matrix, &seed, c).ok_or(OpenError::BadTransport)
}

/// The RNG of [`kat_check`]: `kat_digest("package-kat-rng" || counter)` blocks. Public and
/// predictable; it carries the `CryptoRng` marker only because `build_package` requires it.
struct KatRng {
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl TryRng for KatRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for d in dst {
            if self.used == self.block.len() {
                let input = [b"package-kat-rng".as_slice(), &self.counter.to_le_bytes()].concat();
                self.block = kat_digest(&input);
                self.counter += 1;
                self.used = 0;
            }
            *d = self.block.get(self.used).copied().unwrap_or(0);
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for KatRng {}

/// `pkg_digest` of the [`kat_check`] package.
const KAT_PKG_DIGEST: Digest = [
    0x5d, 0x64, 0xb0, 0xbe, 0x52, 0xf1, 0x10, 0x95, 0xcd, 0x98, 0xf0, 0x86, 0x2f, 0xc2, 0xe0, 0xac,
    0x50, 0x60, 0x00, 0xc9, 0x8a, 0x3e, 0x0e, 0xcf, 0x74, 0x5e, 0x78, 0xf8, 0xbf, 0x5a, 0x84, 0x8e,
];

/// Known answer of the package bytes, natively and under wasm32: a package of election `[0x11;
/// 32]` (nu 3, theta 2, nf 2, weight 1, cast_at 1, votes `[3, 7]`) built with KEM seeds
/// `[i; 64]` and [`KatRng`].
pub fn kat_check() -> Result<(), &'static str> {
    let params = ElectionParams {
        version: PARAMS_VERSION,
        election_id: [0x11; 32],
        organizer_nonce: [0; 32],
        nu: 3,
        theta: 2,
        quorum_q: 2,
        num_fields: 2,
        max_value: 10,
        start: 0,
        end: 1,
        flags: 0,
        organizer_pk: Vec::new(),
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: 1,
        },
        ballot_rules: [0; 32],
        committee: vec![[0; 32]; 3],
    };
    let eks = (1..=3u8)
        .map(|i| KemDecapsKey::from_seed(&KemSeed::from_bytes(&[i; 64])).encaps_key())
        .collect();
    let keys = VerifiedKeySet {
        params,
        params_digest: [0; 32],
        key_set_digest: [0; 32],
        genesis: [0; 32],
        eks,
    };
    let matrix = Matrix::for_election(&keys.params.election_id).map_err(|_| "KAT_PKG_MATRIX")?;
    let mut rng = KatRng {
        counter: 0,
        block: [0; 32],
        used: 32,
    };
    let bytes = build_package(&keys, &matrix, &[0x55; 32], 1, 1, &[3, 7], &mut rng)
        .map_err(|_| "KAT_PKG_BUILD")?;
    if pkg_digest(&bytes) != KAT_PKG_DIGEST {
        return Err("KAT_PKG_DIGEST");
    }
    Ok(())
}

/// Submission envelope (D4.5): voter -> sequencer -> hub -> wardens, logged as admitted.
/// `version` comes first, so a later format is refused before anything else is read.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BallotEnvelope {
    pub version: u8,
    pub package: Vec<u8>,
    pub voter_pk: Vec<u8>,
    pub voter_sig: Vec<u8>,
    pub validity_proof: Option<Vec<u8>>,
    /// CSP mode: the credential's ML-DSA-65 signature over `eid || voter_id || weight`, the
    /// tuple rebuilt from the package. `None` in census mode.
    pub csp_sig: Option<Vec<u8>>,
}

impl BallotEnvelope {
    /// Signs `pkgDigest` with tag `ballot`; no proof, no credential.
    pub fn sign<R: CryptoRng + ?Sized>(
        package: Vec<u8>,
        sk: &UserSigningKey,
        rng: &mut R,
    ) -> Result<BallotEnvelope, wardens_crypto::CryptoError> {
        let voter_sig = sk.sign(st::BALLOT, &pkg_digest(&package), rng)?;
        Ok(BallotEnvelope {
            version: ENVELOPE_VERSION,
            package,
            voter_pk: sk.public_key().as_bytes().to_vec(),
            voter_sig,
            validity_proof: None,
            csp_sig: None,
        })
    }
}
