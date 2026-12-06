//! Zero packages (hidden revotes spec, "Zero sharing"; RC1, RM4): each committee warden deals,
//! at the key ceremony, one package v4 sharing 0 in every lane with a polynomial of degree
//! <= 2(theta - 1), under the handle `t_d = zero_handle(eid, d)`, with a zero proof, and signs
//! it with its identity key. The tally adds the valid ones, so the sums hide the tally from
//! fewer than theta wardens while any 2 theta - 1 sums give it.
use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wardens_crypto::{Digest, EncapsKey, WardenSigningKey, h, zero_handle};

use crate::ElectionId;
use crate::encoding::Writer;
use crate::error::TallyError;
use crate::package::{Package, parse_package, pkg_digest};
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};
use crate::tally::verify_warden_sig;

/// Largest zero proof the hub and the SDK accept (as a ballot proof).
pub const MAX_ZERO_PROOF_BYTES: usize = crate::wire::MAX_PROOF_BYTES;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ZeroError {
    #[error("invalid zero package: {0}")]
    Invalid(String),
    #[error("zero prover failed: {0}")]
    Prover(String),
}

/// Dealer side: builds dealer `d`'s zero package for the committee's encapsulation keys (index
/// order) and proves it. Returns `(package bytes, zero proof)`.
pub trait ZeroProver: Send + Sync {
    fn deal(
        &self,
        params: &ElectionParams,
        dealer: u8,
        eks: &[EncapsKey],
    ) -> Result<(Vec<u8>, Vec<u8>), ZeroError>;
}

/// Hub and verifier side: the proof shows that the package's shares lie on a polynomial of
/// degree <= 2(theta - 1) with constant 0 in every lane, `e = s + mask` and the `h` tags.
pub trait ZeroVerifier: Send + Sync {
    fn verify(
        &self,
        params: &ElectionParams,
        dealer: u8,
        eks: &[Vec<u8>],
        package: &[u8],
        proof: &[u8],
    ) -> Result<(), ZeroError>;
}

/// `H("zero-proof", proof)`.
pub fn zero_proof_digest(proof: &[u8]) -> Digest {
    h(ht::ZERO_PROOF, &[proof])
}

/// What dealer `d` signs (tag `zero-package`): `H("zero-package", eid || d || pkgDigest ||
/// H("zero-proof", proof))`.
pub fn zero_package_digest(
    election_id: &ElectionId,
    dealer: u8,
    package_digest: &Digest,
    proof: &[u8],
) -> Digest {
    let mut w = Writer::with_capacity(97);
    w.raw(election_id)
        .u8(dealer)
        .raw(package_digest)
        .raw(&zero_proof_digest(proof));
    h(ht::ZERO_PACKAGE, &[&w.finish()])
}

/// A dealer's signed zero package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroPackage {
    pub election_id: ElectionId,
    pub dealer: u8,
    pub package: Vec<u8>,
    pub proof: Vec<u8>,
    pub sig: Vec<u8>,
}

impl ZeroPackage {
    pub fn create<R: CryptoRng + ?Sized>(
        params: &ElectionParams,
        dealer: u8,
        package: Vec<u8>,
        proof: Vec<u8>,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<ZeroPackage, wardens_crypto::CryptoError> {
        let d = zero_package_digest(&params.election_id, dealer, &pkg_digest(&package), &proof);
        let sig = sk.sign(st::ZERO_PACKAGE, &d, rng)?;
        Ok(ZeroPackage {
            election_id: params.election_id,
            dealer,
            package,
            proof,
            sig,
        })
    }

    pub fn digest(&self) -> Digest {
        pkg_digest(&self.package)
    }

    /// Signed by committee member `dealer`, a package v4 of this election under `t_d`, a proof
    /// under the size cap. The proof itself is the [`ZeroVerifier`]'s.
    pub fn check(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<Package, TallyError> {
        let bad = |why: &str| TallyError::BadZeroPackage {
            dealer: self.dealer,
            reason: why.into(),
        };
        if self.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        if self.proof.len() > MAX_ZERO_PROOF_BYTES {
            return Err(bad("proof over the size cap"));
        }
        let pkg = parse_package(params, &self.package).map_err(|e| bad(&e.to_string()))?;
        if pkg.handle != zero_handle(&params.election_id, self.dealer) {
            return Err(bad("handle is not the dealer's zero handle"));
        }
        let d = zero_package_digest(&self.election_id, self.dealer, &self.digest(), &self.proof);
        verify_warden_sig(
            params,
            trusted,
            self.dealer,
            st::ZERO_PACKAGE,
            &d,
            &self.sig,
        )?;
        Ok(pkg)
    }
}

/// `H("zero-set", eid || count || (d || pkgDigest)...)` over the valid zero packages, by dealer.
pub fn zero_set_digest(election_id: &ElectionId, set: &[(u8, Digest)]) -> Digest {
    let mut w = Writer::with_capacity(36 + 33 * set.len());
    w.raw(election_id).len_prefix(set.len());
    for (d, p) in set {
        w.u8(*d).raw(p);
    }
    h(ht::ZERO_SET, &[&w.finish()])
}
