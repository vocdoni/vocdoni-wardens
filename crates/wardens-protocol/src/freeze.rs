//! Verified-mode freeze (README "Verified tally"): every warden checks the frozen exclusion set
//! and recomputes the counted set before it signs one `FreezeAck`, and releases its sum only
//! under a `FreezeCertificate` holding the acks of all nu wardens over the same freeze.
use std::collections::BTreeSet;

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_crypto::{Digest, WardenSigningKey, h};

use crate::ElectionId;
use crate::encoding::Writer;
use crate::error::TallyError;
use crate::params::{ElectionParams, TrustedWardens};
use crate::tags::{hash as ht, sig as st};
use crate::tally::{
    ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage, select_counted, verify_warden_sig,
};

/// `H("counted-set", election_id || count || pkgDigest_1 || ... )`, digests in log order.
pub fn counted_set_digest(election_id: &ElectionId, counted: &[LoggedPackage]) -> Digest {
    let mut w = Writer::with_capacity(36 + 32 * counted.len());
    w.raw(election_id).len_prefix(counted.len());
    for p in counted {
        w.raw(&p.digest);
    }
    h(ht::COUNTED_SET, &[&w.finish()])
}

/// What a warden acks: the final log, the exclusion set and the counted set they give.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Freeze {
    pub election_id: ElectionId,
    pub batch_count: u32,
    pub manifest_head: Digest,
    pub exclusion_digest: Digest,
    pub counted_set_digest: Digest,
}

/// Body of tag `freeze-ack`:
/// `election_id || i || batch_count || manifest_head || exclusion_digest || counted_set_digest`.
pub fn freeze_ack_body(f: &Freeze, index: u8) -> Vec<u8> {
    let mut w = Writer::with_capacity(133);
    w.raw(&f.election_id)
        .u8(index)
        .u32(f.batch_count)
        .raw(&f.manifest_head)
        .raw(&f.exclusion_digest)
        .raw(&f.counted_set_digest);
    w.finish()
}

/// One warden's signature over a [`Freeze`]. A warden signs at most one per election.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeAck {
    pub freeze: Freeze,
    pub index: u8,
    pub sig: Vec<u8>,
}

impl FreezeAck {
    pub fn create<R: CryptoRng + ?Sized>(
        freeze: Freeze,
        index: u8,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<FreezeAck, wardens_crypto::CryptoError> {
        let sig = sk.sign(st::FREEZE_ACK, &freeze_ack_body(&freeze, index), rng)?;
        Ok(FreezeAck { freeze, index, sig })
    }

    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.freeze.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        let body = freeze_ack_body(&self.freeze, self.index);
        verify_warden_sig(
            params,
            trusted,
            self.index,
            st::FREEZE_ACK,
            &body,
            &self.sig,
        )
    }
}

/// The acks of every committee member over one [`Freeze`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeCertificate {
    pub freeze: Freeze,
    pub acks: Vec<FreezeAck>,
}

impl FreezeCertificate {
    /// Exactly nu acks, one per committee index, each over this freeze and valid against
    /// `trusted`. Since a warden acks once, no two different certificates can verify.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.freeze.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        // Count first, so a long list costs no signature checks.
        if self.acks.len() != usize::from(params.nu) {
            return Err(TallyError::IncompleteCertificate {
                got: self.acks.len(),
                nu: params.nu,
            });
        }
        let mut seen = BTreeSet::new();
        for ack in &self.acks {
            if ack.freeze != self.freeze {
                return Err(TallyError::FreezeMismatch);
            }
            if !seen.insert(ack.index) {
                return Err(TallyError::DuplicateIndex(ack.index));
            }
            ack.verify(params, trusted)?;
        }
        Ok(())
    }
}

/// Hub -> warden: the frozen inputs with the signed reports that justify `X`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeRequest {
    pub manifest: FinalManifest,
    pub set: ExclusionSet,
    pub reports: Vec<ExclusionReport>,
    pub counted_set_digest: Digest,
}

impl FreezeRequest {
    pub fn freeze(&self) -> Freeze {
        Freeze {
            election_id: self.manifest.election_id,
            batch_count: self.manifest.batch_count,
            manifest_head: self.manifest.manifest_head,
            exclusion_digest: self.set.exclusion_digest,
            counted_set_digest: self.counted_set_digest,
        }
    }

    /// Warden check before it acks, `log` being its own log already matched to the manifest:
    /// theta or more valid reports with distinct indices, `X` by `exclusion_min_reports` over
    /// them, and the counted set recomputed from `log` and `X` gives `counted_set_digest`.
    pub fn check(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
        log: &[LoggedPackage],
    ) -> Result<Freeze, TallyError> {
        let (m, set) = (&self.manifest, &self.set);
        if m.election_id != params.election_id
            || set.election_id != params.election_id
            || set.manifest_head != m.manifest_head
        {
            return Err(TallyError::MismatchedInputs);
        }
        set.check()?;
        let mut seen = BTreeSet::new();
        for r in &self.reports {
            r.verify(params, trusted)?;
            if r.manifest_head != m.manifest_head {
                return Err(TallyError::MismatchedInputs);
            }
            if !seen.insert(r.index) {
                return Err(TallyError::DuplicateIndex(r.index));
            }
        }
        if seen.len() < usize::from(params.theta) {
            return Err(TallyError::TooFewReports {
                got: seen.len(),
                theta: params.theta,
            });
        }
        let rule = ExclusionSet::from_reports_min(
            params.election_id,
            m.manifest_head,
            &self.reports,
            params.exclusion_min_reports(),
        );
        if rule != *set {
            return Err(TallyError::ExclusionMismatch);
        }
        let counted = select_counted(log, &set.as_set());
        if counted_set_digest(&params.election_id, &counted) != self.counted_set_digest {
            return Err(TallyError::CountedSetMismatch);
        }
        Ok(self.freeze())
    }
}
