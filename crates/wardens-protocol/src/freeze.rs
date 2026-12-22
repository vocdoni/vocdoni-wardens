//! Verified-mode freeze (SPEC.md "Verified tally"): the exclusion set is the union of the lists
//! of a quorum of `Ready` messages, each listed package with a valid complaint. Every warden
//! checks that and recomputes the counted set before it signs one `FreezeAck`, and releases its
//! sum only under a `FreezeCertificate` holding a quorum of acks over the same freeze.
use std::collections::{BTreeMap, BTreeSet};

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_crypto::lattice::Matrix;
use wardens_crypto::{Digest, WardenSigningKey};

use crate::ElectionId;
use crate::complaint::{ComplaintVerifier, Ready, check_entry};
use crate::counted::CountedTree;
use crate::encoding::Writer;
use crate::error::TallyError;
use crate::package::Package;
use crate::params::{ElectionParams, TrustedWardens};
use crate::proofs::ProofsTree;
use crate::tags::sig as st;
use crate::tally::{
    CommitmentSums, ExclusionSet, FinalManifest, LoggedPackage, counted_set, verify_warden_sig,
};

/// `H("counted-root", election_id || count || root)`, `root` the Merkle root over the counted
/// package digests, sorted ([`CountedTree`]).
pub fn counted_set_digest(election_id: &ElectionId, counted: &[LoggedPackage]) -> Digest {
    CountedTree::new(counted.iter().map(|p| p.digest)).digest(election_id)
}

/// What a warden acks: the final log, the exclusion set, the counted set they give and that
/// set's commitment sums.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Freeze {
    pub election_id: ElectionId,
    pub batch_count: u32,
    pub manifest_head: Digest,
    pub exclusion_digest: Digest,
    pub counted_set_digest: Digest,
    /// [`CommitmentSums::digest`] of the counted set.
    pub sums_digest: Digest,
    /// [`ProofsTree::root`] of the counted set's bodies; `None` only in a freeze from before
    /// protocol 14, which is verified and never created again.
    pub proofs_root: Option<Digest>,
}

impl Freeze {
    /// `sums`, built by the checker over the counted set, are the ones this freeze binds.
    pub fn check_sums(&self, sums: &CommitmentSums) -> Result<(), TallyError> {
        if sums.digest(&self.election_id) != self.sums_digest {
            return Err(TallyError::SumsMismatch);
        }
        Ok(())
    }
}

/// Body of an ack: `election_id || i || batch_count || manifest_head || exclusion_digest ||
/// counted_set_digest || sums_digest`, then `proofs_root` when the freeze has one (197 bytes, tag
/// `freeze-ack-proofs`; 165 bytes and `freeze-ack-sums` without).
pub fn freeze_ack_body(f: &Freeze, index: u8) -> Vec<u8> {
    let mut w = Writer::with_capacity(197);
    w.raw(&f.election_id)
        .u8(index)
        .u32(f.batch_count)
        .raw(&f.manifest_head)
        .raw(&f.exclusion_digest)
        .raw(&f.counted_set_digest)
        .raw(&f.sums_digest);
    if let Some(root) = &f.proofs_root {
        w.raw(root);
    }
    w.finish()
}

/// The signing tag of [`freeze_ack_body`].
pub fn freeze_ack_tag(f: &Freeze) -> &'static str {
    match f.proofs_root {
        Some(_) => st::FREEZE_ACK_PROOFS,
        None => st::FREEZE_ACK_SUMS,
    }
}

/// One warden's signature over a [`Freeze`]. A warden signs at most one per election.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeAck {
    pub freeze: Freeze,
    pub index: u8,
    pub sig: Vec<u8>,
}

impl FreezeAck {
    /// Refuses a freeze without a proofs root: no warden signs a freeze without one again.
    pub fn create<R: CryptoRng + ?Sized>(
        freeze: Freeze,
        index: u8,
        sk: &WardenSigningKey,
        rng: &mut R,
    ) -> Result<FreezeAck, TallyError> {
        if freeze.proofs_root.is_none() {
            return Err(TallyError::LegacyFreeze);
        }
        let sig = sk
            .sign(st::FREEZE_ACK_PROOFS, &freeze_ack_body(&freeze, index), rng)
            .map_err(TallyError::Crypto)?;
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
        let tag = freeze_ack_tag(&self.freeze);
        verify_warden_sig(params, trusted, self.index, tag, &body, &self.sig)
    }
}

/// The acks of at least `freeze_quorum` committee members over one [`Freeze`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeCertificate {
    pub freeze: Freeze,
    pub acks: Vec<FreezeAck>,
}

impl FreezeCertificate {
    /// `freeze_quorum` to nu acks with distinct committee indices, each over this freeze and
    /// valid against `trusted`. Two quorums share an honest warden, which acks once, so no two
    /// different certificates verify.
    pub fn verify(
        &self,
        params: &ElectionParams,
        trusted: &TrustedWardens,
    ) -> Result<(), TallyError> {
        if self.freeze.election_id != params.election_id {
            return Err(TallyError::MismatchedInputs);
        }
        // Count first, so a long list costs no signature checks.
        let need = params.freeze_quorum();
        if self.acks.len() < need || self.acks.len() > usize::from(params.nu) {
            return Err(TallyError::IncompleteCertificate {
                got: self.acks.len(),
                need,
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

/// Hub -> warden: the frozen inputs with the Ready messages that justify `X`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeRequest {
    pub manifest: FinalManifest,
    pub set: ExclusionSet,
    /// At least `freeze_quorum` valid Ready messages of distinct wardens; `X` is the union of
    /// their lists.
    pub readys: Vec<Ready>,
    pub counted_set_digest: Digest,
    /// The commitment sums of the counted set: each warden builds its own and compares
    /// ([`Freeze::check_sums`]).
    pub sums_digest: Digest,
    /// The root over the counted set's body hashes: each warden recomputes it from the ones it
    /// stored ([`FreezeRequest::check_proofs_root`]).
    pub proofs_root: Digest,
}

/// What a freeze request's lists are checked against: the checker's own log.
pub struct FreezeContext<'a> {
    pub params: &'a ElectionParams,
    pub trusted: &'a TrustedWardens,
    pub log: &'a [LoggedPackage],
}

/// The complaints of a freeze request held in memory (tests, small elections). Wardens and the
/// SDK fetch and check them one at a time instead (SPEC.md "Limits").
pub struct ComplaintSet<'a> {
    /// `ek` of committee index `i` at position `i - 1`, from a verified key set.
    pub eks: &'a [Vec<u8>],
    /// Every listed package, parsed, by digest.
    pub packages: &'a BTreeMap<Digest, Package>,
    /// The complaint blob of each listed `(index, package digest)`.
    pub proofs: &'a BTreeMap<(u8, Digest), Vec<u8>>,
    pub verifier: Option<&'a dyn ComplaintVerifier>,
    /// The election's matrix: a `Seed` claim that opens its commitment is refused.
    pub matrix: &'a Matrix,
}

impl FreezeRequest {
    pub fn freeze(&self) -> Freeze {
        Freeze {
            election_id: self.manifest.election_id,
            batch_count: self.manifest.batch_count,
            manifest_head: self.manifest.manifest_head,
            exclusion_digest: self.set.exclusion_digest,
            counted_set_digest: self.counted_set_digest,
            sums_digest: self.sums_digest,
            proofs_root: Some(self.proofs_root),
        }
    }

    /// `counted` holds `(package digest, body_hash)` of every counted package as the checker
    /// stored them, in any order.
    pub fn check_proofs_root(&self, counted: &[(Digest, Digest)]) -> Result<(), TallyError> {
        if ProofsTree::new(counted.iter().copied()).root() != self.proofs_root {
            return Err(TallyError::ProofsRootMismatch);
        }
        Ok(())
    }

    /// Every `(index, package digest)` its Ready messages list: the proofs a checker fetches.
    pub fn listed(&self) -> impl Iterator<Item = (u8, Digest)> + '_ {
        self.readys
            .iter()
            .flat_map(|r| r.digests().map(move |d| (r.index, *d)))
    }

    /// Against the checker's own log: a quorum of distinct signed Ready messages listing final
    /// packages only, `X` their union, and the counted set from the log and `X`. The caller then
    /// checks every complaint ([`check_entry`]) and its own sums ([`Freeze::check_sums`]).
    pub fn check_lists(&self, cx: &FreezeContext<'_>) -> Result<Freeze, TallyError> {
        self.check_lists_counted(cx).map(|(freeze, _)| freeze)
    }

    /// [`Self::check_lists`], with the counted set it built from the log, in log order: its
    /// digest is the freeze's `counted_set_digest`.
    pub fn check_lists_counted(
        &self,
        cx: &FreezeContext<'_>,
    ) -> Result<(Freeze, Vec<LoggedPackage>), TallyError> {
        let (params, m, set) = (cx.params, &self.manifest, &self.set);
        if m.election_id != params.election_id
            || set.election_id != params.election_id
            || set.manifest_head != m.manifest_head
        {
            return Err(TallyError::MismatchedInputs);
        }
        set.check()?;
        let need = params.freeze_quorum();
        if self.readys.len() < need || self.readys.len() > usize::from(params.nu) {
            return Err(TallyError::TooFewReadys {
                got: self.readys.len(),
                need,
            });
        }
        // Every voter's final package, built once: the Readys' universe, then the counted set.
        let finals = counted_set(params, cx.log, &BTreeSet::new())?;
        let final_digests: BTreeSet<Digest> = finals.iter().map(|p| p.digest).collect();
        let mut seen = BTreeSet::new();
        for r in &self.readys {
            if !seen.insert(r.index) {
                return Err(TallyError::DuplicateIndex(r.index));
            }
            r.verify(params, cx.trusted, m, &final_digests)?;
        }
        let union = ExclusionSet::from_digests(
            params.election_id,
            m.manifest_head,
            self.listed().map(|(_, d)| d),
        );
        if union != *set {
            return Err(TallyError::ExclusionMismatch);
        }
        let excluded = set.as_set();
        let counted: Vec<LoggedPackage> = (finals.into_iter())
            .filter(|p| !excluded.contains(&p.digest))
            .collect();
        if counted_set_digest(&params.election_id, &counted) != self.counted_set_digest {
            return Err(TallyError::CountedSetMismatch);
        }
        Ok((self.freeze(), counted))
    }

    /// [`Self::check_lists`], then every complaint from `cs`, in parallel; the error reported
    /// is the one of the first failing entry in list order.
    pub fn check(
        &self,
        cx: &FreezeContext<'_>,
        cs: &ComplaintSet<'_>,
    ) -> Result<Freeze, TallyError> {
        let freeze = self.check_lists(cx)?;
        let entries: Vec<_> = self
            .readys
            .iter()
            .flat_map(|r| r.unopenable.iter().map(move |e| (r.index, e)))
            .collect();
        let threads = crate::parallel::threads(crate::validator::MAX_PROOF_THREADS);
        crate::parallel::first_failure(&entries, threads, |(index, e)| {
            let missing = |what: &str| TallyError::BadComplaint {
                index: *index,
                digest: e.digest,
                reason: format!("{what} missing"),
            };
            let ek = usize::from(*index)
                .checked_sub(1)
                .and_then(|i| cs.eks.get(i))
                .ok_or(TallyError::BadIndex(*index))?;
            let pkg = cs
                .packages
                .get(&e.digest)
                .ok_or_else(|| missing("package"))?;
            let proof = cs
                .proofs
                .get(&(*index, e.digest))
                .ok_or_else(|| missing("proof"))?;
            check_entry(cx.params, cs.matrix, *index, e, ek, pkg, proof, cs.verifier)
        })
        .map_err(|(_, e)| e)?;
        Ok(freeze)
    }
}
