//! The verification itself, without IO: the first pass over everything but the batches, then a
//! [`Stream`] fed one batch at a time in log order. The drivers in the parent module read the
//! batches from memory or from the hub.
use std::collections::BTreeSet;

use wardens_crypto::lattice::{CommitmentSum, Matrix};
use wardens_protocol::admission::{Eligible, check_eligibility, check_proof};
use wardens_protocol::batch::{
    LogEntryInfo, batch_digest, log_head_genesis, log_head_next, verify_log_from,
};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet, key_set_digest};
use wardens_protocol::complaint::{ComplaintVerifier, ReadyEntry, check_entry};
use wardens_protocol::error::{CustodyError, TallyError};
use wardens_protocol::freeze::{
    Freeze, FreezeCertificate, FreezeContext, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{
    BallotEnvelope, Package, PackageForm, parse_full_package, parse_package, pkg_digest_of,
};
use wardens_protocol::parallel;
use wardens_protocol::params::{Census, CensusEntry, ElectionParams, TrustedWardens};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    CommitmentSums, Consistency, ExclusionReport, ExclusionSet, FinalManifest, LoggedPackage,
    PartialResult, TallyOutcome, counted_set, tally_partials,
};
use wardens_protocol::validator::{BallotValidator, MAX_PROOF_THREADS, ValidityError};
use wardens_protocol::wire::{AdmissionError, ExclusionsResponse, ResultResponse};
use wardens_protocol::{Digest, ElectionId};

use super::{CountedView, VerifiedOutcome};
use crate::error::VerifyError;

/// The form of the packages the hub logs and serves (SPEC.md "Ballot package").
pub(super) const SERVED: PackageForm = PackageForm::Full;

/// A served package parsed, in its public form; `None` if it is malformed.
pub(super) fn served_package(params: &ElectionParams, bytes: &[u8]) -> Option<Package> {
    match SERVED {
        PackageForm::Public => parse_package(params, bytes).ok(),
        PackageForm::Full => parse_full_package(params, bytes).ok().map(|f| f.package),
    }
}

/// What a verified election is checked with, besides its plain data.
pub(super) struct TallyCheck<'a> {
    pub request: Option<&'a FreezeRequest>,
    pub certificate: Option<&'a FreezeCertificate>,
    pub complaints: &'a dyn ComplaintVerifier,
    pub validator: Option<&'a dyn BallotValidator>,
}

/// Everything served but the batches.
#[derive(Clone, Copy)]
pub(super) struct Served<'a> {
    pub key_set: &'a ElectionKeySet,
    pub census: &'a [CensusEntry],
    pub log: &'a [LogEntryInfo],
    pub manifest: &'a FinalManifest,
    pub exclusions: &'a ExclusionsResponse,
    pub result: &'a ResultResponse,
}

/// The key set of election `id` against `trusted`, and its params against the organizer's create
/// signature: the id binds only the organizer key and nonce, so without the signature the hub
/// could choose the committee and θ (SPEC.md "Who is trusted for what").
pub(crate) fn check_key_set(
    key_set: &ElectionKeySet,
    organizer_sig: &[u8],
    trusted: &TrustedWardens,
    id: &ElectionId,
) -> Result<VerifiedKeySet, VerifyError> {
    let vks = key_set.verify(trusted, None).map_err(VerifyError::KeySet)?;
    if vks.params.election_id != *id {
        return Err(VerifyError::WrongElection);
    }
    vks.params
        .verify_create_sig(organizer_sig)
        .map_err(VerifyError::OrganizerSignature)?;
    Ok(vks)
}

/// A verified election is checked with its freeze evidence, an unverified one without.
pub(super) fn check_mode(params: &ElectionParams, with_evidence: bool) -> Result<(), VerifyError> {
    match (params.verified(), with_evidence) {
        (false, true) => Err(VerifyError::NotVerifiedElection),
        // Its plain data lacks the freeze request a verified election is checked with.
        (true, false) => Err(VerifyError::MissingFreezeRequest),
        _ => Ok(()),
    }
}

/// The log against the manifest: positions, the head chain from the key set's genesis and every
/// custody certificate. The chain is checked in parallel chunks, each from the head its
/// predecessor's last entry claims, which that chunk checks: all pass exactly when the log does.
pub(super) fn check_log(
    vks: &VerifiedKeySet,
    trusted: &TrustedWardens,
    manifest: &FinalManifest,
    log: &[LogEntryInfo],
) -> Result<(), VerifyError> {
    let params = &vks.params;
    if manifest.election_id != params.election_id {
        return Err(VerifyError::WrongElection);
    }
    let threads = parallel::threads(MAX_PROOF_THREADS);
    let size = log.len().div_ceil(threads).max(1);
    let chunks: Vec<(usize, &[LogEntryInfo])> = log
        .chunks(size)
        .enumerate()
        .map(|(i, c)| (i * size, c))
        .collect();
    parallel::first_failure(&chunks, threads, |&(start, part)| {
        let head = match start.checked_sub(1) {
            None => &vks.genesis,
            Some(k) => &log.get(k).ok_or(CustodyError::HeadChain(0))?.log_head,
        };
        let first = u32::try_from(start).map_err(|_| CustodyError::LogPosition(u32::MAX))?;
        verify_log_from(params, trusted, first, head, part).map(|_| ())
    })
    .map_err(|(_, e)| VerifyError::Custody(e))?;
    let head = log.last().map_or(vks.genesis, |e| e.log_head);
    if head != manifest.manifest_head {
        return Err(VerifyError::HeadMismatch { computed: head });
    }
    if u32::try_from(log.len()).ok() != Some(manifest.batch_count) {
        return Err(VerifyError::BatchCountMismatch {
            got: log.len(),
            expected: manifest.batch_count,
        });
    }
    Ok(())
}

/// The unsigned part of [`check_log`]: positions and the head chain from the key set's genesis to
/// the manifest head. What a fetch can check before it downloads any batch.
pub(super) fn check_chain(
    key_set: &ElectionKeySet,
    manifest: &FinalManifest,
    log: &[LogEntryInfo],
) -> Result<(), VerifyError> {
    let params = &key_set.params;
    if manifest.election_id != params.election_id {
        return Err(VerifyError::WrongElection);
    }
    let pd = params.digest();
    let mut head = log_head_genesis(
        &params.election_id,
        &pd,
        &key_set_digest(&pd, &key_set.keys),
    );
    for (i, e) in log.iter().enumerate() {
        let n = u32::try_from(i).map_err(|_| CustodyError::LogPosition(u32::MAX))?;
        if e.batch_no != n {
            return Err(CustodyError::LogPosition(e.batch_no).into());
        }
        if e.prev_head != head || log_head_next(&head, n, &e.d_b) != e.log_head {
            return Err(CustodyError::HeadChain(n).into());
        }
        head = e.log_head;
    }
    if head != manifest.manifest_head {
        return Err(VerifyError::HeadMismatch { computed: head });
    }
    if u32::try_from(log.len()).ok() != Some(manifest.batch_count) {
        return Err(VerifyError::BatchCountMismatch {
            got: log.len(),
            expected: manifest.batch_count,
        });
    }
    Ok(())
}

/// `envelopes` against their log entry: `K`, and `D_b` over their package digests.
pub(super) fn check_batch(
    params: &ElectionParams,
    entry: &LogEntryInfo,
    envelopes: &[BallotEnvelope],
    threads: usize,
) -> Result<(), VerifyError> {
    if u32::try_from(envelopes.len()).ok() != Some(entry.k) {
        return Err(VerifyError::BatchDataMismatch(entry.batch_no));
    }
    let digests = parallel::map(envelopes, threads, |e| {
        pkg_digest_of(params, SERVED, &e.package)
    });
    let digests: Vec<Digest> = digests
        .into_iter()
        .collect::<Result<_, _>>()
        .map_err(|_| VerifyError::BatchDataMismatch(entry.batch_no))?;
    if batch_digest(&params.election_id, &digests) != entry.d_b {
        return Err(VerifyError::BatchDataMismatch(entry.batch_no));
    }
    Ok(())
}

/// A logged package read again after the first pass: subtracted from the commitment sums
/// (superseded) or checked against its complaints (excluded, verified elections).
#[derive(Clone, Copy, Debug)]
pub(super) struct Revisit {
    pub position: u32,
    pub digest: Digest,
    pub prove: bool,
}

/// The batches to read again, in log order, with what to do with each package.
pub(super) type Plan = Vec<(u32, Vec<Revisit>)>;

/// The second pass. It keeps the log as `LoggedPackage`s and each package's nonce, about 100
/// bytes per ballot, and per warden the sum of the commitments of every package outside the
/// exclusion set; [`Stream::settle`] names the superseded ones to subtract.
pub(super) struct Stream<'a> {
    vks: &'a VerifiedKeySet,
    trusted: &'a TrustedWardens,
    served: Served<'a>,
    tally: Option<TallyCheck<'a>>,
    set: &'a ExclusionSet,
    excluded: BTreeSet<Digest>,
    census: Option<Census>,
    matrix: Matrix,
    pub threads: usize,
    next: usize,
    log: Vec<LoggedPackage>,
    nonces: Vec<[u8; 32]>,
    sums: RunningSums,
    counted: Vec<LoggedPackage>,
    proven: BTreeSet<Digest>,
}

impl<'a> Stream<'a> {
    /// The first pass past the key set and the log ([`check_key_set`], [`check_mode`],
    /// [`check_log`]): census, exclusion set, freeze evidence and every partial and abstain
    /// signature, before any batch is read.
    pub fn begin(
        vks: &'a VerifiedKeySet,
        trusted: &'a TrustedWardens,
        served: Served<'a>,
        tally: Option<TallyCheck<'a>>,
    ) -> Result<Self, VerifyError> {
        let params = &vks.params;
        let eid = &params.election_id;
        // A CSP election has no census: any census data with it is refused.
        if params.csp_key().is_none() || !served.census.is_empty() {
            params.check_census(served.census)?;
        }
        let census = params
            .csp_key()
            .is_none()
            .then(|| Census::new(served.census.iter().copied()));
        let manifest_head = served.manifest.manifest_head;
        let set = served
            .exclusions
            .set
            .as_ref()
            .ok_or(VerifyError::MissingExclusionSet)?;
        set.check()?;
        if set.election_id != *eid || set.manifest_head != manifest_head {
            return Err(VerifyError::ManifestHeadMismatch);
        }
        match &tally {
            Some(t) => check_freeze_evidence(params, trusted, served.manifest, set, t)?,
            None => check_reports(
                params,
                trusted,
                manifest_head,
                set,
                &served.exclusions.frozen_reports,
            )?,
        }
        check_records(params, trusted, manifest_head, set, served.result)?;
        Ok(Stream {
            vks,
            trusted,
            served,
            tally,
            set,
            excluded: set.as_set(),
            census,
            matrix: election_matrix(params)?,
            threads: parallel::threads(MAX_PROOF_THREADS),
            next: 0,
            log: Vec::new(),
            nonces: Vec::new(),
            sums: RunningSums::new(params),
            counted: Vec::new(),
            proven: BTreeSet::new(),
        })
    }

    /// The next logged batch: `K` and `D_b`, every package eligible (and with a validator its
    /// ballot proof), its commitments added unless it is excluded.
    pub fn batch(&mut self, envelopes: &[BallotEnvelope]) -> Result<(), VerifyError> {
        let params: &'a ElectionParams = &self.vks.params;
        let entry = self
            .served
            .log
            .get(self.next)
            .ok_or(VerifyError::BatchCountMismatch {
                got: self.next.saturating_add(1),
                expected: self.served.manifest.batch_count,
            })?;
        self.next += 1;
        let batch_no = entry.batch_no;
        check_batch(params, entry, envelopes, self.threads)?;
        let validator = self.tally.as_ref().and_then(|t| t.validator);
        if validator.is_some() && envelopes.iter().any(|e| e.validity_proof.is_none()) {
            return Err(VerifyError::MissingBallotProofs);
        }
        // The hub's and the wardens' admission check, on every logged package.
        let census = self.census.as_ref();
        let checked = parallel::map(envelopes, self.threads, |env| {
            let e = check_eligibility(params, census, env, SERVED).map_err(Fail::Ineligible)?;
            if let Some(v) = validator {
                check_proof(params, v, &e, env.validity_proof.as_deref()).map_err(Fail::Proof)?;
            }
            Ok(e)
        });
        for (pos, r) in checked.into_iter().enumerate() {
            let position =
                u32::try_from(pos).map_err(|_| VerifyError::BatchDataMismatch(batch_no))?;
            let Eligible {
                package: pkg,
                digest,
                ..
            } = r.map_err(|e| match e {
                Fail::Ineligible(AdmissionError::Malformed | AdmissionError::WrongElection) => {
                    VerifyError::MalformedPackage { batch_no, position }
                }
                Fail::Ineligible(error) => VerifyError::Ineligible {
                    batch_no,
                    position,
                    error,
                },
                Fail::Proof(e) => VerifyError::BallotProof {
                    batch_no,
                    reason: format!("package {position}: {e}"),
                },
            })?;
            if !self.excluded.contains(&digest) {
                self.sums.apply(&pkg, true)?;
            }
            self.log.push(LoggedPackage {
                batch_no,
                position,
                voter_id: pkg.voter_id,
                digest,
                cast_at: pkg.cast_at,
            });
            self.nonces.push(pkg.nonce);
        }
        Ok(())
    }

    /// After the last batch: no repeated package, the counted set (within the voter cap), a
    /// verified election's Ready lists and freeze against it. Returns the batches to read again.
    pub fn settle(&mut self) -> Result<Plan, VerifyError> {
        let params = &self.vks.params;
        let eid = params.election_id;
        if self.next != self.served.log.len() {
            return Err(VerifyError::BatchCountMismatch {
                got: self.next,
                expected: self.served.manifest.batch_count,
            });
        }
        // A package digest or `(voter_id, nonce)` appears once in the whole log; a replayed
        // earlier package would otherwise become its voter's last (SPEC.md "Admission rules").
        if let Some(p) = first_repeat(&self.log, &self.nonces) {
            return Err(VerifyError::RepeatedPackage {
                batch_no: p.batch_no,
                position: p.position,
            });
        }
        self.nonces = Vec::new();
        // Over the voter cap the election is invalid: no bound on the result holds.
        let counted = counted_set(params, &self.log, &self.excluded)?;
        if let Some(t) = &self.tally {
            let req = t.request.ok_or(VerifyError::MissingFreezeRequest)?;
            let cert = t.certificate.ok_or(VerifyError::MissingFreezeCertificate)?;
            let cx = FreezeContext {
                params,
                trusted: self.trusted,
                log: &self.log,
            };
            let requested = req.check_lists(&cx)?;
            // The sums are complete only after the batches read again: `finish` checks them.
            let want = Freeze {
                election_id: eid,
                batch_count: self.served.manifest.batch_count,
                manifest_head: self.served.manifest.manifest_head,
                exclusion_digest: self.set.exclusion_digest,
                counted_set_digest: counted_set_digest(&eid, &counted),
                sums_digest: cert.freeze.sums_digest,
            };
            if cert.freeze != want || requested != want {
                return Err(VerifyError::FreezeMismatch);
            }
        }
        // `counted` follows the log's order, so one walk finds the packages outside it.
        let mut plan: Plan = Vec::new();
        let mut rest = counted.iter().peekable();
        for p in &self.log {
            if rest
                .peek()
                .is_some_and(|c| (c.batch_no, c.position) == (p.batch_no, p.position))
            {
                rest.next();
                continue;
            }
            let prove = self.excluded.contains(&p.digest);
            if prove && self.tally.is_none() {
                continue;
            }
            let r = Revisit {
                position: p.position,
                digest: p.digest,
                prove,
            };
            match plan.last_mut() {
                Some((n, v)) if *n == p.batch_no => v.push(r),
                _ => plan.push((p.batch_no, vec![r])),
            }
        }
        self.counted = counted;
        Ok(plan)
    }

    /// Batch `batch_no` of the plan read again: its `D_b` gives the packages of the first pass,
    /// superseded ones are subtracted. Returns the excluded ones, parsed, for their complaints.
    pub fn revisit(
        &mut self,
        batch_no: u32,
        needs: &[Revisit],
        envelopes: &[BallotEnvelope],
    ) -> Result<Vec<(Digest, Package)>, VerifyError> {
        let params = &self.vks.params;
        let entry = usize::try_from(batch_no)
            .ok()
            .and_then(|i| self.served.log.get(i))
            .ok_or(VerifyError::BatchDataMismatch(batch_no))?;
        check_batch(params, entry, envelopes, self.threads)?;
        let mut prove = Vec::new();
        for r in needs {
            let position = r.position;
            let pkg = usize::try_from(position)
                .ok()
                .and_then(|i| envelopes.get(i))
                .and_then(|e| served_package(params, &e.package))
                .ok_or(VerifyError::MalformedPackage { batch_no, position })?;
            if r.prove {
                prove.push((r.digest, pkg));
            } else {
                self.sums.apply(&pkg, false)?;
            }
        }
        Ok(prove)
    }

    /// The Ready listings of excluded package `d`, in Ready order.
    pub fn listings(&self, d: &Digest) -> Vec<(u8, ReadyEntry)> {
        self.tally
            .as_ref()
            .and_then(|t| t.request)
            .map(|req| {
                req.readys
                    .iter()
                    .filter_map(|r| r.entry(d).map(|e| (r.index, *e)))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The checker of a verified election's complaints.
    pub fn complaints(&self) -> Option<Complaints<'_>> {
        self.tally.as_ref().map(|t| Complaints {
            params: &self.vks.params,
            matrix: &self.matrix,
            key_set: self.served.key_set,
            verifier: t.complaints,
        })
    }

    /// Excluded package `d` has one valid complaint.
    pub fn proven(&mut self, d: Digest) {
        self.proven.insert(d);
    }

    /// Every excluded package proven, every partial's aggregate against the sums of the counted
    /// set, the published result and its range.
    pub fn finish(self) -> Result<(VerifiedOutcome, Option<CountedView>), VerifyError> {
        let params = &self.vks.params;
        let eid = params.election_id;
        if self.tally.is_some()
            && let Some(d) = self.excluded.iter().find(|d| !self.proven.contains(*d))
        {
            return Err(unproven(*d).into());
        }
        let count = u64::try_from(self.counted.len()).unwrap_or(u64::MAX);
        if self.sums.count != count {
            return Err(VerifyError::BadAggregate {
                index: 0,
                reason: "commitment sums do not cover the counted set".into(),
            });
        }
        // The certified sums are the ones a light check uses: r wardens signed them.
        if let Some(cert) = self.tally.as_ref().and_then(|t| t.certificate) {
            cert.freeze.check_sums(&self.sums.to_commitment_sums())?;
        }
        let csd = counted_set_digest(&eid, &self.counted);
        let res = self.served.result;
        for p in &res.partials {
            check_aggregate(params, &self.matrix, &csd, &self.sums, p).map_err(|e| {
                VerifyError::BadAggregate {
                    index: p.index,
                    reason: match e {
                        TallyError::BadAggregate { reason, .. } => reason,
                        e => e.to_string(),
                    },
                }
            })?;
        }
        let outcome = |tally: Vec<u64>, consistency| VerifiedOutcome {
            tally,
            consistency,
            excluded: self.set.excluded.len(),
            partials: res.partials.len(),
            state: res.state,
        };
        let verified = self.tally.is_some();
        let out = match res.state {
            ElectionState::Finished => {
                let computed = check_finished(params, res, self.counted.len(), verified)?;
                outcome(computed.tally, computed.consistency)
            }
            ElectionState::Failed(FailReason::Inconsistent) => {
                if res.result.is_some() {
                    return Err(VerifyError::UnexpectedResult);
                }
                match tally_partials(params, &res.partials) {
                    Err(TallyError::Inconsistent) => outcome(Vec::new(), Consistency::NoCrossCheck),
                    Err(e) => return Err(e.into()),
                    Ok(_) => return Err(VerifyError::FailureNotProven),
                }
            }
            other => return Err(VerifyError::NotVerifiable(other)),
        };
        let view = verified.then_some(CountedView {
            log: self.log,
            excluded: self.excluded,
        });
        Ok((out, view))
    }
}

/// Checks one complaint of a verified election against the logged package and the key set.
pub(super) struct Complaints<'a> {
    params: &'a ElectionParams,
    matrix: &'a Matrix,
    key_set: &'a ElectionKeySet,
    verifier: &'a dyn ComplaintVerifier,
}

impl Complaints<'_> {
    pub fn check(
        &self,
        index: u8,
        entry: &ReadyEntry,
        pkg: &Package,
        proof: &[u8],
    ) -> Result<(), TallyError> {
        let ek = usize::from(index)
            .checked_sub(1)
            .and_then(|k| self.key_set.keys.get(k))
            .map(|k| k.ek.as_slice())
            .ok_or(TallyError::BadIndex(index))?;
        check_entry(
            self.params,
            self.matrix,
            index,
            entry,
            ek,
            pkg,
            proof,
            Some(self.verifier),
        )
    }
}

/// An excluded package that no listing proved.
pub(super) fn unproven(d: Digest) -> TallyError {
    TallyError::BadComplaint {
        index: 0,
        digest: d,
        reason: "no valid complaint for an excluded package".into(),
    }
}

/// Why a logged envelope fails the check.
enum Fail {
    Ineligible(AdmissionError),
    Proof(ValidityError),
}

/// A verified election's freeze request and certificate against the manifest and exclusion set;
/// the certificate's signatures here, its counted-set digest once the batches give the set.
fn check_freeze_evidence(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    manifest: &FinalManifest,
    set: &ExclusionSet,
    t: &TallyCheck<'_>,
) -> Result<(), VerifyError> {
    let req = t.request.ok_or(VerifyError::MissingFreezeRequest)?;
    if req.manifest != *manifest || req.set != *set {
        return Err(VerifyError::FreezeMismatch);
    }
    let cert = t.certificate.ok_or(VerifyError::MissingFreezeCertificate)?;
    cert.verify(params, trusted)?;
    if cert.freeze != req.freeze() {
        return Err(VerifyError::FreezeMismatch);
    }
    Ok(())
}

/// An unverified election's exclusion set: the union of at least θ frozen reports of distinct
/// wardens, each signed and bound to the manifest.
fn check_reports(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    manifest_head: Digest,
    set: &ExclusionSet,
    reports: &[ExclusionReport],
) -> Result<(), VerifyError> {
    let mut seen = BTreeSet::new();
    for r in reports {
        r.verify(params, trusted)?;
        if r.manifest_head != manifest_head {
            return Err(VerifyError::ManifestHeadMismatch);
        }
        if !seen.insert(r.index) {
            return Err(VerifyError::DuplicateReport(r.index));
        }
    }
    // The hub freezes `X` only with at least θ reports (SPEC.md "What if wardens are down?").
    if seen.len() < usize::from(params.theta) {
        return Err(VerifyError::TooFewReports {
            got: seen.len(),
            theta: params.theta,
        });
    }
    let recomputed = ExclusionSet::from_reports(params.election_id, manifest_head, reports);
    if recomputed != *set {
        return Err(VerifyError::ExclusionNotUnion);
    }
    Ok(())
}

/// A finished election's published result: the tally its partials (aggregates checked already)
/// give, within its range; a certified empty counted set needs no partial, its tally is zero.
pub(super) fn check_finished(
    params: &ElectionParams,
    res: &ResultResponse,
    counted: usize,
    verified: bool,
) -> Result<TallyOutcome, VerifyError> {
    let published = res.result.as_ref().ok_or(VerifyError::MissingResult)?;
    let computed = if verified && counted == 0 && res.partials.is_empty() {
        TallyOutcome {
            tally: vec![0; usize::from(params.num_fields)],
            consistency: Consistency::Consistent,
        }
    } else {
        tally_partials(params, &res.partials)?
    };
    if published.election_id != params.election_id
        || published.tally != computed.tally
        || published.consistency != computed.consistency
    {
        return Err(VerifyError::ResultMismatch);
    }
    check_tally_bound(params, counted, &computed.tally)?;
    Ok(computed)
}

/// Every partial and abstain: one per index, in every election, as a warden publishes once
/// (SPEC.md "What the hub can and cannot do"); signed and bound to the manifest and exclusion set.
fn check_records(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    manifest_head: Digest,
    set: &ExclusionSet,
    res: &ResultResponse,
) -> Result<(), VerifyError> {
    check_records_of(params, trusted, manifest_head, set.exclusion_digest, res)
}

/// [`check_records`] against the manifest head and exclusion digest alone.
pub(super) fn check_records_of(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    manifest_head: Digest,
    exclusion_digest: Digest,
    res: &ResultResponse,
) -> Result<(), VerifyError> {
    let mut seen = BTreeSet::new();
    for i in res
        .partials
        .iter()
        .map(|p| p.index)
        .chain(res.abstains.iter().map(|a| a.index))
    {
        if !seen.insert(i) {
            return Err(VerifyError::DuplicateRecord(i));
        }
    }
    for p in &res.partials {
        p.verify(params, trusted)?;
        if p.manifest_head != manifest_head || p.exclusion_digest != exclusion_digest {
            return Err(VerifyError::InputsMismatch(p.index));
        }
    }
    for a in &res.abstains {
        a.verify(params, trusted)?;
        if a.manifest_head != manifest_head || a.exclusion_digest != exclusion_digest {
            return Err(VerifyError::InputsMismatch(a.index));
        }
    }
    Ok(())
}

/// The first logged package, in log order, whose digest or `(voter_id, nonce)` an earlier one
/// has. Sorting positions by key keeps the check at a few bytes per ballot.
fn first_repeat<'l>(log: &'l [LoggedPackage], nonces: &[[u8; 32]]) -> Option<&'l LoggedPackage> {
    let mut order: Vec<usize> = (0..log.len()).collect();
    let mut first: Option<usize> = None;
    let mut scan = |order: &[usize], same: &dyn Fn(usize, usize) -> bool| {
        for w in order.windows(2) {
            if let [a, b] = *w
                && same(a, b)
            {
                first = Some(first.map_or(b, |f| f.min(b)));
            }
        }
    };
    let digest = |i: usize| log.get(i).map(|p| p.digest);
    order.sort_unstable_by_key(|&i| (digest(i), i));
    scan(&order, &|a, b| digest(a) == digest(b));
    let key = |i: usize| (log.get(i).map(|p| p.voter_id), nonces.get(i));
    order.sort_unstable_by_key(|&i| (key(i), i));
    scan(&order, &|a, b| key(a) == key(b));
    first.and_then(|i| log.get(i))
}

/// Per warden, the sum of the commitments of the packages added minus those subtracted, and
/// their count. Sums are mod p, so a subtraction is exact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct RunningSums {
    sums: Vec<CommitmentSum>,
    count: u64,
}

impl RunningSums {
    pub fn new(params: &ElectionParams) -> RunningSums {
        RunningSums {
            sums: (0..params.nu)
                .map(|_| CommitmentSum::new(usize::from(params.num_fields)))
                .collect(),
            count: 0,
        }
    }

    /// Adds (`add`) or subtracts one package parsed for this election.
    pub fn apply(&mut self, pkg: &Package, add: bool) -> Result<(), TallyError> {
        if pkg.commitments.len() != self.sums.len()
            || pkg
                .commitments
                .iter()
                .zip(&self.sums)
                .any(|(c, s)| c.t0.len() != s.t0.len() || c.t1.len() != s.t1.len())
        {
            return Err(TallyError::FieldCount);
        }
        self.count = if add {
            self.count.checked_add(1)
        } else {
            self.count.checked_sub(1)
        }
        .ok_or(TallyError::FieldCount)?;
        for (s, c) in self.sums.iter_mut().zip(&pkg.commitments) {
            for (a, b) in s.t0.iter_mut().zip(&c.t0).chain(s.t1.iter_mut().zip(&c.t1)) {
                if add {
                    *a += *b;
                } else {
                    *a -= *b;
                }
            }
        }
        Ok(())
    }

    pub fn warden(&self, index: u8) -> Option<&CommitmentSum> {
        self.sums.get(usize::from(index).checked_sub(1)?)
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    pub fn to_commitment_sums(&self) -> CommitmentSums {
        CommitmentSums::from_parts(self.sums.clone(), self.count)
    }
}

/// `PartialResult::check_aggregate` over [`RunningSums`]: the partial (signature already
/// verified) opens its warden's sum, with the checker's own counted-set digest and count.
fn check_aggregate(
    params: &ElectionParams,
    matrix: &Matrix,
    counted_set_digest: &Digest,
    sums: &RunningSums,
    p: &PartialResult,
) -> Result<(), TallyError> {
    if p.counted_set_digest != *counted_set_digest {
        return Err(TallyError::CountedSetMismatch);
    }
    let s = p.field_sums(params)?;
    let r = p.randomness()?;
    let sum = sums.warden(p.index).ok_or(TallyError::BadIndex(p.index))?;
    wardens_crypto::lattice::check_aggregate(matrix, &s, &r, sum, sums.count()).map_err(|e| {
        TallyError::BadAggregate {
            index: p.index,
            reason: e.to_string(),
        }
    })
}

/// The election's public matrix. Expansion fails only if 256 counters all give a singular block,
/// which no election meets in practice; it is reported against no warden (index 0).
pub(super) fn election_matrix(params: &ElectionParams) -> Result<Matrix, VerifyError> {
    Matrix::for_election(&params.election_id).map_err(|e| VerifyError::BadAggregate {
        index: 0,
        reason: format!("election matrix: {e}"),
    })
}

/// No ballot proof bounds a voter's values, so a modified client can push a field tally past
/// what honest ballots allow. Each of the `counted` ballots adds at most `max_value` per field,
/// so `tally[f] <= max_value * |C|` (SPEC.md "Who is trusted for what").
fn check_tally_bound(
    params: &ElectionParams,
    counted: usize,
    tally: &[u64],
) -> Result<(), VerifyError> {
    let counted = u64::try_from(counted).unwrap_or(u64::MAX);
    let bound = u128::from(params.max_value) * u128::from(counted);
    for (field, &value) in tally.iter().enumerate() {
        if u128::from(value) > bound {
            return Err(VerifyError::TallyOutOfRange {
                field,
                value,
                bound,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardens_crypto::Fp;
    use wardens_crypto::lattice::Commitment;
    use wardens_protocol::params::{Eligibility, PARAMS_VERSION};

    fn params() -> ElectionParams {
        ElectionParams {
            version: PARAMS_VERSION,
            election_id: [1; 32],
            organizer_nonce: [2; 32],
            nu: 3,
            theta: 2,
            quorum_q: 2,
            num_fields: 4,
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
            committee: Vec::new(),
        }
    }

    /// A package with pseudo-random commitments (its ciphertexts play no part in the sums).
    fn package(params: &ElectionParams, seed: u64) -> Package {
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            Fp::from_canonical(x >> 1).unwrap()
        };
        let shape = CommitmentSum::new(usize::from(params.num_fields));
        Package {
            election_id: params.election_id,
            voter_id: [0; 32],
            nonce: [0; 32],
            weight: 1,
            cast_at: 0,
            cds: Vec::new(),
            commitments: (0..params.nu)
                .map(|_| Commitment {
                    t0: shape.t0.iter().map(|_| next()).collect(),
                    t1: shape.t1.iter().map(|_| next()).collect(),
                })
                .collect(),
        }
    }

    /// Adding every package and subtracting the superseded and excluded ones gives the sums
    /// and count `CommitmentSums` builds over the counted ones alone.
    #[test]
    fn running_sums_equal_the_sums_of_the_counted_set() {
        let params = params();
        let pkgs: Vec<Package> = (1..=8).map(|i| package(&params, i)).collect();
        let dropped = [1usize, 4, 5];
        let mut running = RunningSums::new(&params);
        let mut direct = CommitmentSums::new(&params);
        for (i, p) in pkgs.iter().enumerate() {
            running.apply(p, true).unwrap();
            if !dropped.contains(&i) {
                direct.add(p).unwrap();
            }
        }
        for &i in &dropped {
            running.apply(&pkgs[i], false).unwrap();
        }
        assert_eq!(running.count(), direct.count());
        for index in 1..=params.nu {
            assert_eq!(running.warden(index), direct.warden(index));
        }
        assert_eq!(running.to_commitment_sums(), direct);
        assert_ne!(running.warden(1), RunningSums::new(&params).warden(1));
        assert!(RunningSums::new(&params).apply(&pkgs[0], false).is_err());
    }

    #[test]
    fn the_first_repeat_is_the_earliest_later_copy() {
        let lp = |position: u32, voter: u8, digest: u8| LoggedPackage {
            batch_no: 0,
            position,
            voter_id: [voter; 32],
            digest: [digest; 32],
            cast_at: 0,
        };
        let log = [
            lp(0, 1, 1),
            lp(1, 2, 2),
            lp(2, 1, 3),
            lp(3, 3, 2),
            lp(4, 1, 5),
        ];
        let nonces = [[1; 32], [1; 32], [2; 32], [3; 32], [1; 32]];
        // Position 3 repeats position 1's digest, position 4 position 0's (voter, nonce).
        assert_eq!(first_repeat(&log, &nonces).map(|p| p.position), Some(3));
        assert_eq!(
            first_repeat(&log[..4], &nonces[..4]).map(|p| p.position),
            Some(3)
        );
        assert_eq!(first_repeat(&log[..3], &nonces[..3]), None);
        let mut nonces = nonces;
        nonces[2] = [1; 32];
        assert_eq!(first_repeat(&log, &nonces).map(|p| p.position), Some(2));
    }
}
