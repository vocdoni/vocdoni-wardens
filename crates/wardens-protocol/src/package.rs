//! CanonicalPackage v4: build (voter), parse (hub, warden), open (warden) (D4). The identity
//! field is the handle `t` (hidden revotes spec); outside verified elections it holds the voter id.
use core::ops::Range;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use wardens_crypto::{
    CT_LEN, Ciphertext, Digest, Fp, KemDecapsKey, SharedKey, UserSigningKey, ballot_ctx, h, handle,
    share_with_coeffs, warden_stream,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ceremony::VerifiedKeySet;
use crate::encoding::{Reader, Writer};
use crate::error::{OpenError, PackageError};
use crate::params::ElectionParams;
use crate::tags::{hash as ht, sig as st};
use crate::{ElectionId, VoterId};

/// The v3 layout with the voter id replaced by the handle; `ctx = ballot_ctx(eid, handle,
/// nonce)`. Parse refuses any other version.
pub const PACKAGE_VERSION: u8 = 4;
/// `version (1) || election_id (32) || handle (32) || nonce (32)`.
pub const HEADER_LEN: usize = 97;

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

    /// `97 + nu * (1120 + 8 nf)`.
    pub fn len(&self) -> usize {
        HEADER_LEN + self.nu * (CT_LEN + 32 + 8 * self.nf)
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    fn slot(&self, index: u8) -> Option<usize> {
        let i = usize::from(index).checked_sub(1)?;
        (i < self.nu).then_some(i)
    }

    /// Bytes of `e_{i,1..nf}`.
    pub fn e_range(&self, index: u8) -> Option<Range<usize>> {
        let i = self.slot(index)?;
        let start = HEADER_LEN + i * 8 * self.nf;
        Some(start..start + 8 * self.nf)
    }

    /// Bytes of `ct_i`.
    pub fn ct_range(&self, index: u8) -> Option<Range<usize>> {
        let i = self.slot(index)?;
        let start = HEADER_LEN + self.nu * 8 * self.nf + i * CT_LEN;
        Some(start..start + CT_LEN)
    }

    /// Bytes of `h_i`.
    pub fn h_range(&self, index: u8) -> Option<Range<usize>> {
        let i = self.slot(index)?;
        let start = HEADER_LEN + self.nu * (8 * self.nf + CT_LEN) + i * 32;
        Some(start..start + 32)
    }
}

/// A parsed CanonicalPackage. `e` is warden-major: `e[(i-1)*nf + (f-1)]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub election_id: ElectionId,
    /// The handle `t` in verified elections; the voter id (`H("voter-id", pk)`) otherwise.
    pub handle: Digest,
    pub nonce: [u8; 32],
    pub e: Vec<Fp>,
    pub cts: Vec<Ciphertext>,
    pub h: Vec<Digest>,
}

/// `pkgDigest = H("pkg-digest", CanonicalPackage)`.
pub fn pkg_digest(bytes: &[u8]) -> Digest {
    h(ht::PKG_DIGEST, &[bytes])
}

/// Strict parse: exact length, [`PACKAGE_VERSION`], the election's id, canonical field elements.
pub fn parse_package(params: &ElectionParams, bytes: &[u8]) -> Result<Package, PackageError> {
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
    let handle = r.array()?;
    let nonce = r.array()?;
    let mut e = Vec::with_capacity(layout.nu * layout.nf);
    for _ in 0..layout.nu * layout.nf {
        e.push(r.fp()?);
    }
    let mut cts = Vec::with_capacity(layout.nu);
    for _ in 0..layout.nu {
        cts.push(Ciphertext::from_slice(r.take(CT_LEN)?)?);
    }
    let mut hs = Vec::with_capacity(layout.nu);
    for _ in 0..layout.nu {
        hs.push(r.array()?);
    }
    r.finish()?;
    Ok(Package {
        election_id,
        handle,
        nonce,
        e,
        cts,
        h: hs,
    })
}

/// Voter-side secrets a ballot validity proof is built from.
pub struct PackageWitness {
    pub nonce: [u8; 32],
    /// Per field, the theta polynomial coefficients; `coeffs[f][0]` is the vote.
    pub coeffs: Vec<Zeroizing<Vec<Fp>>>,
    /// `K_i` per warden, in index order.
    pub keys: Vec<SharedKey>,
}

impl core::fmt::Debug for PackageWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PackageWitness(<redacted>)")
    }
}

/// Voter side (D4 steps 1-4). `handle` is [`HandleOpening::handle`] in a verified election and
/// the voter id otherwise. `votes[f] <= max_value` is enforced client-side only.
pub fn build_package<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    handle: &Digest,
    votes: &[u64],
    rng: &mut R,
) -> Result<Vec<u8>, PackageError> {
    build_package_with_witness(keys, handle, votes, rng).map(|(bytes, _)| bytes)
}

/// [`build_package`] that also returns the witness, for a voter that attaches a validity proof.
pub fn build_package_with_witness<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    handle: &Digest,
    votes: &[u64],
    rng: &mut R,
) -> Result<(Vec<u8>, PackageWitness), PackageError> {
    if votes.iter().any(|&v| v > keys.params.max_value) {
        return Err(PackageError::VoteOutOfRange);
    }
    build_shared(keys, handle, votes, keys.params.theta, rng)
}

/// RM4: dealer `d`'s zero package, 0 in every lane on polynomials of degree 2(theta - 1), under
/// the handle `zero_handle(eid, d)`, with its witness (for the zero proof).
pub fn build_zero_package<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    dealer: u8,
    rng: &mut R,
) -> Result<(Vec<u8>, PackageWitness), PackageError> {
    let t = wardens_crypto::zero_handle(&keys.params.election_id, dealer);
    let zeros = vec![0u64; usize::from(keys.params.num_fields)];
    let coeffs = keys
        .params
        .theta
        .checked_mul(2)
        .and_then(|c| c.checked_sub(1))
        .ok_or(PackageError::VoteCount)?;
    build_shared(keys, &t, &zeros, coeffs, rng)
}

/// Shares each value on a polynomial with `coeffs` coefficients, masks and encapsulates.
fn build_shared<R: CryptoRng + ?Sized>(
    keys: &VerifiedKeySet,
    handle: &Digest,
    votes: &[u64],
    coeffs_per_lane: u8,
    rng: &mut R,
) -> Result<(Vec<u8>, PackageWitness), PackageError> {
    let params = &keys.params;
    let layout = PackageLayout::new(params);
    let (nu, nf) = (layout.nu, layout.nf);
    if votes.len() != nf {
        return Err(PackageError::VoteCount);
    }
    if keys.eks.len() != nu {
        return Err(PackageError::KeyCount);
    }
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    let ctx = ballot_ctx(&params.election_id, handle, &nonce);
    // shares[f][i] = P_f(i+1)
    let mut shares: Vec<Zeroizing<Vec<Fp>>> = Vec::with_capacity(nf);
    let mut coeffs: Vec<Zeroizing<Vec<Fp>>> = Vec::with_capacity(nf);
    for &v in votes {
        let b = Fp::from_canonical(v).ok_or(PackageError::VoteOutOfRange)?;
        let (c, sh) = share_with_coeffs(b, coeffs_per_lane, params.nu, rng)?;
        coeffs.push(c);
        shares.push(sh);
    }
    let mut ks: Vec<SharedKey> = Vec::with_capacity(nu);
    let mut e = Writer::with_capacity(nu * nf * 8);
    let mut cts = Writer::with_capacity(nu * CT_LEN);
    let mut hs = Writer::with_capacity(nu * 32);
    for (i, ek) in keys.eks.iter().enumerate() {
        let index = u8::try_from(i + 1).map_err(|_| PackageError::KeyCount)?;
        let (ct, k) = ek.encaps(rng);
        let (h_i, mask) = warden_stream(&k, &ctx, index, nf);
        let mut s_i: Zeroizing<Vec<Fp>> = Zeroizing::new(Vec::with_capacity(nf));
        for sf in &shares {
            s_i.push(*sf.get(i).ok_or(PackageError::KeyCount)?);
        }
        for (s, m) in s_i.iter().zip(mask.iter()) {
            e.fp(*s + *m);
        }
        cts.raw(ct.as_bytes());
        hs.raw(&h_i);
        ks.push(k);
    }
    let mut w = Writer::with_capacity(layout.len());
    w.u8(PACKAGE_VERSION)
        .raw(&params.election_id)
        .raw(handle)
        .raw(&nonce)
        .raw(&e.finish())
        .raw(&cts.finish())
        .raw(&hs.finish());
    let witness = PackageWitness {
        nonce,
        coeffs,
        keys: ks,
    };
    Ok((w.finish(), witness))
}

/// Warden side (D4 "Opening"): decapsulate (total), recompute `h_i` in constant time, unmask.
/// `h_i` binds `K_i` only, so an altered `e_i` opens to a shifted share (README, hub table).
pub fn open_share(
    params: &ElectionParams,
    index: u8,
    dk: &KemDecapsKey,
    pkg: &Package,
) -> Result<Zeroizing<Vec<Fp>>, OpenError> {
    open_share_keyed(params, index, dk, pkg).map(|(shares, _)| shares)
}

/// [`open_share`] that also returns `K_i`, the private input of a tally proof.
pub fn open_share_keyed(
    params: &ElectionParams,
    index: u8,
    dk: &KemDecapsKey,
    pkg: &Package,
) -> Result<(Zeroizing<Vec<Fp>>, SharedKey), OpenError> {
    let nf = usize::from(params.num_fields);
    let i = usize::from(index).checked_sub(1).ok_or(OpenError::Index)?;
    let ct = pkg.cts.get(i).ok_or(OpenError::Index)?;
    let expected = pkg.h.get(i).ok_or(OpenError::Index)?;
    let e = pkg.e.get(i * nf..(i + 1) * nf).ok_or(OpenError::Index)?;
    let k = dk.decaps(ct);
    let ctx = ballot_ctx(&pkg.election_id, &pkg.handle, &pkg.nonce);
    let (got, mask) = warden_stream(&k, &ctx, index, nf);
    if !bool::from(got.ct_eq(expected)) {
        return Err(OpenError::BadTransport);
    }
    let shares = Zeroizing::new(e.iter().zip(mask.iter()).map(|(e, m)| *e - *m).collect());
    Ok((shares, k))
}

/// The opening `(voter_id, rho)` of a package's handle. The hub checks it at admission and keeps
/// it privately; it is never logged, served or sent to a warden. Debug output is redacted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct HandleOpening {
    pub voter_id: VoterId,
    pub rho: [u8; 32],
}

impl core::fmt::Debug for HandleOpening {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HandleOpening(<redacted>)")
    }
}

impl HandleOpening {
    /// A fresh opening for `voter_id`: `rho` is 32 random bytes, never reused.
    pub fn random<R: CryptoRng + ?Sized>(voter_id: VoterId, rng: &mut R) -> HandleOpening {
        let mut rho = [0u8; 32];
        rng.fill_bytes(&mut rho);
        HandleOpening { voter_id, rho }
    }

    /// `t = handle(eid, voter_id, rho)`.
    pub fn handle(&self, election_id: &ElectionId) -> Digest {
        handle(election_id, &self.voter_id, &self.rho)
    }
}

/// Submission envelope (D4.5): voter -> sequencer -> hub, never sent to wardens. A verified
/// election's envelope carries the handle opening and no voter key or signature (the ballot
/// proof shows the credential); any other election's carries a signature and no opening.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BallotEnvelope {
    pub package: Vec<u8>,
    pub voter_pk: Vec<u8>,
    pub voter_sig: Vec<u8>,
    pub validity_proof: Option<Vec<u8>>,
    pub opening: Option<HandleOpening>,
}

impl BallotEnvelope {
    /// A verified election's envelope: the package, its handle opening and its ballot proof.
    pub fn verified(
        package: Vec<u8>,
        opening: HandleOpening,
        validity_proof: Vec<u8>,
    ) -> BallotEnvelope {
        BallotEnvelope {
            package,
            voter_pk: Vec::new(),
            voter_sig: Vec::new(),
            validity_proof: Some(validity_proof),
            opening: Some(opening),
        }
    }

    /// Signs `pkgDigest` with tag `ballot`.
    pub fn sign<R: CryptoRng + ?Sized>(
        package: Vec<u8>,
        sk: &UserSigningKey,
        rng: &mut R,
    ) -> Result<BallotEnvelope, wardens_crypto::CryptoError> {
        let voter_sig = sk.sign(st::BALLOT, &pkg_digest(&package), rng)?;
        Ok(BallotEnvelope {
            package,
            voter_pk: sk.public_key().as_bytes().to_vec(),
            voter_sig,
            validity_proof: None,
            opening: None,
        })
    }
}
