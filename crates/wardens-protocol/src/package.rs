//! CanonicalPackage v8: build (voter), parse (hub, warden, verifier), check (warden) (D4). The
//! header binds the voter's eligibility weight and signed cast time; each warden's slot holds
//! its ML-KEM ciphertext `ct_i` and a lattice commitment to its shares, whose opening seed
//! derives from the encapsulated key. A package has two forms (SPEC.md "Ballot package"): the
//! full form the voter submits, with every `ct_i`, and the public form logged and served, with
//! `cd_i = H("kem-ct", ct_i)` in place of each `ct_i`. The digest is over the public form.
use core::ops::Range;

use rand_core::{CryptoRng, Infallible, TryCryptoRng, TryRng};
use serde::{Deserialize, Serialize};
use wardens_crypto::lattice::{
    Commitment, LatticeError, Matrix, Opening, T0_BYTES, check, commit, expand_r, kat_digest,
};
use wardens_crypto::{
    CT_LEN, Ciphertext, Digest, Fp, KemDecapsKey, KemSeed, UserPublicKey, UserSigningKey,
    ballot_ctx, h, lattice_seed, share_with_coeffs,
};
use zeroize::Zeroizing;

use crate::ceremony::VerifiedKeySet;
use crate::encoding::{Reader, Writer};
use crate::error::{DecodeError, OpenError, PackageError};
use crate::params::{ElectionParams, Eligibility, MAX_CENSUS_WEIGHT, PARAMS_VERSION};
use crate::tags::{hash as ht, sig as st};
use crate::{ElectionId, VoterId};

/// Packages with a voter-signed `cast_at` and a public form; parse refuses any other version.
pub const PACKAGE_VERSION: u8 = 8;
/// `version (1) || election_id (32) || voter_id (32) || nonce (32) || weight u64 LE (8) ||
/// cast_at u64 LE (8)`.
pub const HEADER_LEN: usize = 113;
/// Bytes of `cd_i` in the public form.
pub const CD_LEN: usize = 32;
/// Bytes of the header nonce.
const NONCE_RANGE: Range<usize> = 65..97;
/// Bytes of the header `cast_at` (unix seconds, little endian).
pub const CAST_AT_RANGE: Range<usize> = 105..113;
/// Clock skew allowed between voters, hub and wardens (seconds): `cast_at` may be this far
/// ahead of a checker's clock, or of `end` (SPEC.md "Ballot order").
pub const CLOCK_SKEW: u64 = 300;
/// The envelope format: `package` is the full form when submitted, the public form when
/// offered, logged or served. [`crate::admission`] refuses any other version as `Malformed`.
pub const ENVELOPE_VERSION: u8 = 2;

/// Which of the two encodings some package bytes are. It comes from the caller's context, never
/// from trying both parses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageForm {
    /// Header and, per warden, `ct_i || t0_i || t1_i`: what the voter builds and submits.
    Full,
    /// Header and, per warden, `cd_i || t0_i || t1_i`: what the hub logs, offers and serves.
    Public,
}

/// Byte layout of a package for given (nu, nf); all lengths derive from the params. The plain
/// ranges are of the full form, the `public_` ones of the public form.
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

    /// Full form: `ct_i (1088) || t0_i (10_240) || t1_i (8 nf)`.
    pub fn slot_len(&self) -> usize {
        CT_LEN + T0_BYTES + 8 * self.nf
    }

    /// Full form: `HEADER_LEN + nu * slot_len`.
    pub fn len(&self) -> usize {
        HEADER_LEN + self.nu * self.slot_len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// Public form: `cd_i (32) || t0_i (10_240) || t1_i (8 nf)`.
    pub fn public_slot_len(&self) -> usize {
        CD_LEN + T0_BYTES + 8 * self.nf
    }

    /// Public form: `HEADER_LEN + nu * public_slot_len`, 1,056 bytes per slot below [`len`].
    ///
    /// [`len`]: PackageLayout::len
    pub fn public_len(&self) -> usize {
        HEADER_LEN + self.nu * self.public_slot_len()
    }

    /// Length of `form`.
    pub fn len_of(&self, form: PackageForm) -> usize {
        match form {
            PackageForm::Full => self.len(),
            PackageForm::Public => self.public_len(),
        }
    }

    fn slot_start(&self, index: u8, slot_len: usize) -> Option<usize> {
        let i = usize::from(index).checked_sub(1)?;
        (i < self.nu).then_some(HEADER_LEN + i * slot_len)
    }

    /// Full form: bytes of `ct_i`.
    pub fn ct_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index, self.slot_len())?;
        Some(start..start + CT_LEN)
    }

    /// Full form: bytes of `t0_i`, NTT form.
    pub fn t0_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index, self.slot_len())? + CT_LEN;
        Some(start..start + T0_BYTES)
    }

    /// Full form: bytes of `t1_{i,1..nf}`.
    pub fn t1_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index, self.slot_len())? + CT_LEN + T0_BYTES;
        Some(start..start + 8 * self.nf)
    }

    /// Public form: bytes of `cd_i`.
    pub fn cd_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index, self.public_slot_len())?;
        Some(start..start + CD_LEN)
    }

    /// Public form: bytes of `t0_i`, NTT form.
    pub fn public_t0_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index, self.public_slot_len())? + CD_LEN;
        Some(start..start + T0_BYTES)
    }

    /// Public form: bytes of `t1_{i,1..nf}`.
    pub fn public_t1_range(&self, index: u8) -> Option<Range<usize>> {
        let start = self.slot_start(index, self.public_slot_len())? + CD_LEN + T0_BYTES;
        Some(start..start + 8 * self.nf)
    }
}

/// A parsed package in its public form: per warden, in index order, `cd_i` and its commitment.
/// The type every verifier takes.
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
    /// `cd_i = H("kem-ct", ct_i)` per warden.
    pub cds: Vec<Digest>,
    pub commitments: Vec<Commitment>,
}

impl Package {
    /// `cd_i` of warden `index`'s slot; `None` outside the committee.
    pub fn cd(&self, index: u8) -> Option<Digest> {
        let i = usize::from(index).checked_sub(1)?;
        self.cds.get(i).copied()
    }

    /// The public form [`parse_package`] read this package from; that parse is strict, so this
    /// is its inverse.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = header_writer(self, self.cds.len() * (CD_LEN + T0_BYTES));
        let mut slot = Vec::new();
        for (cd, c) in self.cds.iter().zip(&self.commitments) {
            slot.clear();
            slot.extend_from_slice(cd);
            c.write(&mut slot);
            w.raw(&slot);
        }
        w.finish()
    }

    /// `pkgDigest` of this package.
    pub fn digest(&self) -> Digest {
        pkg_digest(&self.to_bytes())
    }
}

/// A parsed package in its full form: the public form plus every warden's ciphertext, which
/// hashes to its `cd_i` by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FullPackage {
    pub package: Package,
    pub cts: Vec<Ciphertext>,
}

impl FullPackage {
    /// The full form [`parse_full_package`] read this package from.
    pub fn to_bytes(&self) -> Vec<u8> {
        let p = &self.package;
        let mut w = header_writer(p, self.cts.len() * (CT_LEN + T0_BYTES));
        let mut slot = Vec::new();
        for (ct, c) in self.cts.iter().zip(&p.commitments) {
            slot.clear();
            slot.extend_from_slice(ct.as_bytes());
            c.write(&mut slot);
            w.raw(&slot);
        }
        w.finish()
    }

    /// Warden `index`'s ciphertext; `None` outside the committee.
    pub fn ct(&self, index: u8) -> Option<&Ciphertext> {
        self.cts.get(usize::from(index).checked_sub(1)?)
    }
}

impl core::ops::Deref for FullPackage {
    type Target = Package;

    fn deref(&self) -> &Package {
        &self.package
    }
}

fn header_writer(p: &Package, body: usize) -> Writer {
    let mut w = Writer::with_capacity(HEADER_LEN + body);
    w.u8(PACKAGE_VERSION)
        .raw(&p.election_id)
        .raw(&p.voter_id)
        .raw(&p.nonce)
        .u64(p.weight)
        .u64(p.cast_at);
    w
}

/// `pkgDigest = H("pkg-digest", CanonicalPackage)`.
pub fn pkg_digest(bytes: &[u8]) -> Digest {
    h(ht::PKG_DIGEST, &[bytes])
}

/// `cd_i = H("kem-ct", ct_i)`, the binding of a delivery ciphertext (SPEC.md "Ballot package").
pub fn kem_ct_digest(ct: &Ciphertext) -> Digest {
    h(ht::KEM_CT, &[ct.as_bytes()])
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

/// The header checks of [`parse_package`] (exact public-form length, [`PACKAGE_VERSION`], the
/// election's id, a weight in `1..=MAX_CENSUS_WEIGHT`) without touching the body, so a cheap
/// refusal does not pay for the full parse. A package is accepted only after the full parse too.
pub fn parse_header(params: &ElectionParams, bytes: &[u8]) -> Result<PackageHeader, PackageError> {
    parse_header_of(params, PackageForm::Public, bytes)
}

/// [`parse_header`] of bytes of the given form.
pub fn parse_header_of(
    params: &ElectionParams,
    form: PackageForm,
    bytes: &[u8],
) -> Result<PackageHeader, PackageError> {
    let expected = PackageLayout::new(params).len_of(form);
    if bytes.len() != expected {
        return Err(PackageError::Length {
            expected,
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

fn read_commitment(r: &mut Reader<'_>, nf: usize) -> Result<Commitment, PackageError> {
    Ok(
        Commitment::read(r.take(T0_BYTES + 8 * nf)?, nf).map_err(|e| match e {
            LatticeError::NonCanonical => DecodeError::NonCanonicalField,
            _ => DecodeError::InvalidValue("commitment"),
        })?,
    )
}

/// Strict parse of the public form: exact length, [`PACKAGE_VERSION`], the election's id, a
/// weight in `1..=MAX_CENSUS_WEIGHT`, canonical field elements. The full form is refused (its
/// length differs by 1,056 bytes per slot).
pub fn parse_package(params: &ElectionParams, bytes: &[u8]) -> Result<Package, PackageError> {
    let layout = PackageLayout::new(params);
    let h = parse_header(params, bytes)?;
    let mut r = Reader::new(bytes);
    r.take(HEADER_LEN)?;
    let mut cds = Vec::with_capacity(layout.nu);
    let mut commitments = Vec::with_capacity(layout.nu);
    for _ in 0..layout.nu {
        cds.push(r.array()?);
        commitments.push(read_commitment(&mut r, layout.nf)?);
    }
    r.finish()?;
    Ok(Package {
        election_id: h.election_id,
        voter_id: h.voter_id,
        nonce: h.nonce,
        weight: h.weight,
        cast_at: h.cast_at,
        cds,
        commitments,
    })
}

/// Strict parse of the full form, as [`parse_package`]; each `cd_i` is computed here.
pub fn parse_full_package(
    params: &ElectionParams,
    bytes: &[u8],
) -> Result<FullPackage, PackageError> {
    let layout = PackageLayout::new(params);
    let h = parse_header_of(params, PackageForm::Full, bytes)?;
    let mut r = Reader::new(bytes);
    r.take(HEADER_LEN)?;
    let mut cts = Vec::with_capacity(layout.nu);
    let mut commitments = Vec::with_capacity(layout.nu);
    for _ in 0..layout.nu {
        cts.push(Ciphertext::from_slice(r.take(CT_LEN)?)?);
        commitments.push(read_commitment(&mut r, layout.nf)?);
    }
    r.finish()?;
    Ok(FullPackage {
        package: Package {
            election_id: h.election_id,
            voter_id: h.voter_id,
            nonce: h.nonce,
            weight: h.weight,
            cast_at: h.cast_at,
            cds: cts.iter().map(kem_ct_digest).collect(),
            commitments,
        },
        cts,
    })
}

/// The public form of full-form `bytes` (strictly parsed first).
pub fn public_form(params: &ElectionParams, bytes: &[u8]) -> Result<Vec<u8>, PackageError> {
    Ok(parse_full_package(params, bytes)?.package.to_bytes())
}

/// `pkgDigest` of full-form `bytes`: the digest of its public form.
pub fn full_pkg_digest(params: &ElectionParams, bytes: &[u8]) -> Result<Digest, PackageError> {
    Ok(pkg_digest(&public_form(params, bytes)?))
}

/// `pkgDigest` of package `bytes` of the given form.
pub fn pkg_digest_of(
    params: &ElectionParams,
    form: PackageForm,
    bytes: &[u8],
) -> Result<Digest, PackageError> {
    match form {
        PackageForm::Full => full_pkg_digest(params, bytes),
        PackageForm::Public => Ok(pkg_digest(bytes)),
    }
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

/// Warden side (D4 "Opening"): [`OpenError::CtMismatch`] before any decapsulation unless `ct`
/// hashes to `cd_i`, [`OpenError::BadTransport`] if the commitment does not open under its
/// seed. `t1` is bound only through `r_i`, so an altered `t1` opens to a shifted share.
pub fn check_share(
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    dk: &KemDecapsKey,
    pkg: &Package,
    ct: &Ciphertext,
) -> Result<Opening, OpenError> {
    let i = usize::from(index).checked_sub(1).ok_or(OpenError::Index)?;
    if i >= usize::from(params.nu) {
        return Err(OpenError::Index);
    }
    let c = pkg.commitments.get(i).ok_or(OpenError::Index)?;
    if pkg.cd(index) != Some(kem_ct_digest(ct)) {
        return Err(OpenError::CtMismatch);
    }
    let ctx = ballot_ctx(&pkg.election_id, &pkg.voter_id, &pkg.nonce);
    let seed = lattice_seed(&dk.decaps(ct), &ctx, index);
    check(matrix, &seed, c).ok_or(OpenError::BadTransport)
}

/// [`check_share`] of a full-form package with its own `ct_i`: the voter's and the tests' check.
pub fn check_full_share(
    params: &ElectionParams,
    matrix: &Matrix,
    index: u8,
    dk: &KemDecapsKey,
    full: &FullPackage,
) -> Result<Opening, OpenError> {
    let ct = full.ct(index).ok_or(OpenError::Index)?;
    check_share(params, matrix, index, dk, &full.package, ct)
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

/// `pkg_digest` of the [`kat_check`] package's public form.
const KAT_PKG_DIGEST: Digest = [
    0x9a, 0x0f, 0x6b, 0x5a, 0x04, 0xf9, 0xef, 0xfa, 0xa2, 0x8d, 0xb6, 0x8a, 0xe0, 0xf8, 0x70, 0xf4,
    0xdd, 0x9f, 0xd9, 0x4b, 0x2e, 0xb4, 0x5c, 0x6d, 0x16, 0x6a, 0xb3, 0x15, 0xb8, 0x58, 0x89, 0x6f,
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
    let digest = full_pkg_digest(&keys.params, &bytes).map_err(|_| "KAT_PKG_PARSE")?;
    if digest != KAT_PKG_DIGEST {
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
    /// Signs `pkgDigest` of the full-form `package` (the digest of its public form) with tag
    /// `ballot`; no proof, no credential.
    pub fn sign<R: CryptoRng + ?Sized>(
        params: &ElectionParams,
        package: Vec<u8>,
        sk: &UserSigningKey,
        rng: &mut R,
    ) -> Result<BallotEnvelope, PackageError> {
        let voter_sig = sk.sign(st::BALLOT, &full_pkg_digest(params, &package)?, rng)?;
        let voter_pk = sk.public_key().as_bytes().to_vec();
        BallotEnvelope::from_parts(params, package, voter_pk, voter_sig)
    }

    /// The envelope of a full-form `package` signed elsewhere (an external signer): refused
    /// unless `voter_sig` is `voter_pk`'s tag `ballot` signature over its `pkgDigest`.
    pub fn from_parts(
        params: &ElectionParams,
        package: Vec<u8>,
        voter_pk: Vec<u8>,
        voter_sig: Vec<u8>,
    ) -> Result<BallotEnvelope, PackageError> {
        UserPublicKey::from_bytes(&voter_pk)?.verify(
            st::BALLOT,
            &full_pkg_digest(params, &package)?,
            &voter_sig,
        )?;
        Ok(BallotEnvelope {
            version: ENVELOPE_VERSION,
            package,
            voter_pk,
            voter_sig,
            validity_proof: None,
            csp_sig: None,
        })
    }
}
