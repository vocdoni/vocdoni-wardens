//! Verified-mode freeze (README "Verified tally"): the exclusion set is the union of the lists
//! of a quorum of `Ready` messages, each listed package with a valid complaint; the freeze also
//! binds the hub's selection (its proof, the flags, `n_selected`) and the valid zero packages.
//! Every warden checks all of it before it signs one `FreezeAck`, and releases its sum only
//! under a `FreezeCertificate` holding a quorum of acks over the same freeze.
use std::collections::{BTreeMap, BTreeSet};

use rand_core::CryptoRng;
use serde::{Deserialize, Serialize};
use wardens_crypto::{Digest, WardenSigningKey, h};

use crate::ElectionId;
use crate::complaint::{ComplaintVerifier, Ready, check_entry};
use crate::encoding::Writer;
use crate::error::TallyError;
use crate::package::Package;
use crate::params::{ElectionParams, TrustedWardens};
use crate::selection::{
    SelectionOutput, SelectionStatement, SelectionVerifier, flag_data_digest, selection_digest,
    verify_selection,
};
use crate::tags::{hash as ht, sig as st};
use crate::tally::{
    ExclusionSet, FinalManifest, LoggedPackage, listable_digests, verify_warden_sig,
};
use crate::zero::zero_set_digest;

/// What a warden acks: the final log, the exclusion set, the selection (proof digest, flag data
/// digest, `n_selected`) and the set of valid zero packages.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Freeze {
    pub election_id: ElectionId,
    pub batch_count: u32,
    pub manifest_head: Digest,
    pub exclusion_digest: Digest,
    pub selection_digest: Digest,
    pub flag_digest: Digest,
    pub zero_set_digest: Digest,
    pub n_selected: u32,
}

impl Freeze {
    /// `batch_count || manifest_head || exclusion_digest || selection_digest || flag_digest ||
    /// zero_set_digest || n_selected`.
    fn statement(&self, w: &mut Writer) {
        w.u32(self.batch_count)
            .raw(&self.manifest_head)
            .raw(&self.exclusion_digest)
            .raw(&self.selection_digest)
            .raw(&self.flag_digest)
            .raw(&self.zero_set_digest)
            .u32(self.n_selected);
    }

    /// `H("freeze", election_id || statement)`: the context `T` every tally proof v2 binds.
    pub fn digest(&self) -> Digest {
        let mut w = Writer::with_capacity(200);
        w.raw(&self.election_id);
        self.statement(&mut w);
        h(ht::FREEZE, &[&w.finish()])
    }
}

/// Body of tag `freeze-ack`: `election_id || i || statement` (see [`Freeze::digest`]).
pub fn freeze_ack_body(f: &Freeze, index: u8) -> Vec<u8> {
    let mut w = Writer::with_capacity(201);
    w.raw(&f.election_id).u8(index);
    f.statement(&mut w);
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

/// Hub -> warden: the frozen inputs with the Ready messages that justify `X`. The selection's
/// flags and proof are served on their own (`GET /selection`) and checked against the digests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeRequest {
    pub manifest: FinalManifest,
    pub set: ExclusionSet,
    /// At least `freeze_quorum` valid Ready messages of distinct wardens; `X` is the union of
    /// their lists.
    pub readys: Vec<Ready>,
    pub selection_digest: Digest,
    pub flag_digest: Digest,
    pub n_selected: u32,
    /// The valid zero packages `(dealer, pkgDigest)`, by dealer: every dealt one not in `X`.
    pub zero_set: Vec<(u8, Digest)>,
}

/// What a freeze request's lists are checked against: the checker's own log and its copies of
/// the dealers' signed zero packages `(dealer, pkgDigest)`, one per dealer.
pub struct FreezeContext<'a> {
    pub params: &'a ElectionParams,
    pub trusted: &'a TrustedWardens,
    pub log: &'a [LoggedPackage],
    pub zero: &'a [(u8, Digest)],
}

/// The complaints of a freeze request held in memory (tests, small elections). Wardens and the
/// SDK fetch and check them one at a time instead (README "Limits").
pub struct ComplaintSet<'a> {
    /// `ek` of committee index `i` at position `i - 1`, from a verified key set.
    pub eks: &'a [Vec<u8>],
    /// Every listed package, parsed, by digest.
    pub packages: &'a BTreeMap<Digest, Package>,
    /// The complaint proof of each listed `(index, package digest)`.
    pub proofs: &'a BTreeMap<(u8, Digest), Vec<u8>>,
    pub verifier: Option<&'a dyn ComplaintVerifier>,
}

impl FreezeRequest {
    pub fn freeze(&self) -> Freeze {
        Freeze {
            election_id: self.manifest.election_id,
            batch_count: self.manifest.batch_count,
            manifest_head: self.manifest.manifest_head,
            exclusion_digest: self.set.exclusion_digest,
            selection_digest: self.selection_digest,
            flag_digest: self.flag_digest,
            zero_set_digest: zero_set_digest(&self.manifest.election_id, &self.zero_set),
            n_selected: self.n_selected,
        }
    }

    /// Every `(index, package digest)` its Ready messages list: the proofs a checker fetches.
    pub fn listed(&self) -> impl Iterator<Item = (u8, Digest)> + '_ {
        self.readys
            .iter()
            .flat_map(|r| r.digests().map(move |d| (r.index, *d)))
    }

    /// All but complaints and selection, against the checker's own log and zero packages: a Ready
    /// quorum listing logged or zero packages, `X` their union, the zero set (at least theta) and
    /// `n_selected >= min_selected`. Then [`check_entry`] and [`Self::check_selection`].
    pub fn check_lists(&self, cx: &FreezeContext<'_>) -> Result<Freeze, TallyError> {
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
        let mut finals = listable_digests(cx.log);
        finals.extend(cx.zero.iter().map(|(_, d)| *d));
        let mut seen = BTreeSet::new();
        for r in &self.readys {
            if !seen.insert(r.index) {
                return Err(TallyError::DuplicateIndex(r.index));
            }
            r.verify(params, cx.trusted, m, &finals)?;
        }
        let union = ExclusionSet::from_digests(
            params.election_id,
            m.manifest_head,
            self.listed().map(|(_, d)| d),
        );
        if union != *set {
            return Err(TallyError::ExclusionMismatch);
        }
        let x = set.as_set();
        let valid: Vec<(u8, Digest)> = cx
            .zero
            .iter()
            .filter(|(_, d)| !x.contains(d))
            .copied()
            .collect();
        if valid != self.zero_set {
            return Err(TallyError::ZeroSetMismatch);
        }
        if valid.len() < usize::from(params.theta) {
            return Err(TallyError::TooFewZeroPackages {
                got: valid.len(),
                need: usize::from(params.theta),
            });
        }
        if self.n_selected < params.revotes.min_selected {
            return Err(TallyError::BelowMinSelected {
                got: self.n_selected,
                min: params.revotes.min_selected,
            });
        }
        Ok(self.freeze())
    }

    /// The published selection is the one this request names (proof and flag digests,
    /// `n_selected`) and its proof verifies over `statement`, which the checker built from its
    /// own log and this request's `X`.
    pub fn check_selection(
        &self,
        statement: &SelectionStatement<'_>,
        output: &SelectionOutput,
        verifier: &dyn SelectionVerifier,
    ) -> Result<(), TallyError> {
        let eid = &self.manifest.election_id;
        if selection_digest(&output.proof) != self.selection_digest
            || flag_data_digest(eid, statement.params.nu, &output.flags) != self.flag_digest
            || output.n_selected != self.n_selected
        {
            return Err(TallyError::SelectionMismatch);
        }
        verify_selection(verifier, statement, output)
            .map_err(|e| TallyError::Selection(e.to_string()))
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
            check_entry(cx.params, *index, e, ek, pkg, proof, cs.verifier)
        })
        .map_err(|(_, e)| e)?;
        Ok(freeze)
    }
}
