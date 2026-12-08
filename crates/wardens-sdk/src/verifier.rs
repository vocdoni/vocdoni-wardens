//! Independent election verification (D7.7), the verified-election tally and voter checks
//! (README "Verified tally") and offline certificate checking (D6.9). Everything is checked
//! against the caller's `TrustedWardens`; the hub or a mirror is just a data source.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use wardens_protocol::admission::{Eligible, check_eligibility, check_proof};
use wardens_protocol::batch::{
    CustodyCertificate, LogEntryInfo, batch_digest, verify_cert_in_log, verify_log,
};
use wardens_protocol::ceremony::ElectionKeySet;
use wardens_protocol::complaint::{ComplaintVerifier, ReadyEntry, check_entry};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{
    Freeze, FreezeCertificate, FreezeContext, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{BallotEnvelope, Package, parse_package, pkg_digest};
use wardens_protocol::params::{Census, CensusEntry, ElectionParams, TrustedWardens};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Consistency, ExclusionSet, FinalManifest, LoggedPackage, TallyOutcome, select_counted,
    tally_partials,
};
use wardens_protocol::tally_proof::{TallyEntry, TallyVerifier, verify_tally_proof};
use wardens_protocol::validator::{BallotValidator, MAX_PROOF_THREADS, ValidityError};
use wardens_protocol::wire::{AdmissionError, ExclusionsResponse, ResultResponse};
use wardens_protocol::{Digest, ElectionId, VoterId};

use crate::client::HubClient;
use crate::error::{NotCounted, ReceiptError, SdkError, VerifyError};

/// Everything D7.7 needs, as served by the hub.
#[derive(Clone, Debug)]
pub struct ElectionData {
    pub key_set: ElectionKeySet,
    pub census: Vec<CensusEntry>,
    pub log: Vec<LogEntryInfo>,
    /// The envelopes of every logged batch, in log order: voter keys and signatures always,
    /// ballot proofs when fetched for an audit.
    pub batches: Vec<Vec<BallotEnvelope>>,
    pub manifest: FinalManifest,
    pub exclusions: ExclusionsResponse,
    pub result: ResultResponse,
}

/// What a verified election adds to [`ElectionData`].
#[derive(Clone, Debug)]
pub struct TallyEvidence {
    /// The freeze request: the Ready messages whose lists make the exclusion set.
    pub request: Option<FreezeRequest>,
    /// Complaint proofs held in memory by `(index, package digest)`: one valid one per
    /// excluded package is enough.
    pub complaints: BTreeMap<(u8, Digest), Vec<u8>>,
    pub certificate: Option<FreezeCertificate>,
    /// The tally proof of each published partial, by index.
    pub proofs: Vec<(u8, Vec<u8>)>,
}

#[derive(Clone, Debug)]
pub struct VerifiedElectionData {
    pub data: ElectionData,
    pub evidence: TallyEvidence,
}

/// A receipt whose package the verified tally counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountedReceipt {
    pub batch_no: u32,
    pub position: u32,
    pub voter_id: VoterId,
    pub tally: Vec<u64>,
    pub consistency: Consistency,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOutcome {
    /// Empty when `state` is `Failed(Inconsistent)`: no tally exists.
    pub tally: Vec<u64>,
    /// Meaningful only for `Finished`.
    pub consistency: Consistency,
    pub excluded: usize,
    pub partials: usize,
    pub state: ElectionState,
}

/// D7.7, pure: key set, census, log chain with every batch's packages (each eligible and
/// logged once), exclusion set, partials and the recomputed tally with its bound. A verified
/// election is refused here: see [`verify_verified_election_data`].
pub fn verify_election_data(
    data: &ElectionData,
    trusted: &TrustedWardens,
) -> Result<VerifiedOutcome, VerifyError> {
    verify_inner(data, trusted, None).map(|(o, _)| o)
}

/// [`verify_election_data`] of a verified election, which also checks the freeze, every
/// complaint and every tally proof against entries rebuilt from the log. With a `validator`,
/// every ballot proof is checked too, so ballot validity does not rest on the wardens.
pub fn verify_verified_election_data(
    d: &VerifiedElectionData,
    trusted: &TrustedWardens,
    verifier: &dyn TallyVerifier,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<VerifiedOutcome, VerifyError> {
    let check = TallyCheck {
        evidence: &d.evidence,
        verifier,
        complaints,
        validator,
        approved: &BTreeSet::new(),
    };
    verify_inner(&d.data, trusted, Some(check)).map(|(o, _)| o)
}

/// "My ballot was counted": [`verify_verified_election_data`] with the params pinned to
/// `expected`, then `receipt` must be logged, the last package of its voter and not excluded.
/// The positive answer rests on the freeze certificate, not on custody certificates;
/// `NotCounted(Excluded)` means a warden proved the package unopenable with a valid complaint.
pub fn verify_ballot_counted(
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
    d: &VerifiedElectionData,
    verifier: &dyn TallyVerifier,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<CountedReceipt, ReceiptError> {
    let check = TallyCheck {
        evidence: &d.evidence,
        verifier,
        complaints,
        validator,
        approved: &BTreeSet::new(),
    };
    counted_receipt(trusted, expected, receipt, &d.data, check)
}

/// [`verify_ballot_counted`] against the hub or a mirror. Each excluded package's complaint proof
/// is checked with `complaints` as it arrives and dropped, so no proof set is held. The outer
/// error is a failed fetch, the inner result the answer.
#[allow(clippy::too_many_arguments)]
pub async fn verify_ballot_counted_online(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
    verifier: &dyn TallyVerifier,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<Result<CountedReceipt, ReceiptError>, SdkError> {
    let d = fetch_without_complaints(client, id, validator.is_some()).await?;
    let approved = match &d.evidence.request {
        Some(req) => check_fetched_complaints(client, id, &d.data, req, complaints).await?,
        None => BTreeSet::new(),
    };
    let check = TallyCheck {
        evidence: &d.evidence,
        verifier,
        complaints,
        validator,
        approved: &approved,
    };
    Ok(counted_receipt(trusted, expected, receipt, &d.data, check))
}

/// The receipt check of [`verify_ballot_counted`] once its checker is set up.
fn counted_receipt(
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
    data: &ElectionData,
    check: TallyCheck<'_>,
) -> Result<CountedReceipt, ReceiptError> {
    if data.key_set.params != *expected {
        return Err(VerifyError::ParamsMismatch.into());
    }
    if !expected.verified() {
        return Err(VerifyError::NotVerifiedElection.into());
    }
    let (outcome, view) = verify_inner(data, trusted, Some(check))?;
    if outcome.state != ElectionState::Finished {
        return Err(ReceiptError::NoTally(outcome.state));
    }
    let view = view.ok_or(VerifyError::TallyVerifierRequired)?;
    let mine = view
        .log
        .iter()
        .rev()
        .find(|p| p.digest == *receipt)
        .ok_or(ReceiptError::NotFound)?;
    if view.log.iter().any(|p| {
        p.voter_id == mine.voter_id && (p.batch_no, p.position) > (mine.batch_no, mine.position)
    }) {
        return Err(ReceiptError::NotCounted(NotCounted::Superseded));
    }
    if view.excluded.contains(receipt) {
        return Err(ReceiptError::NotCounted(NotCounted::Excluded));
    }
    Ok(CountedReceipt {
        batch_no: mine.batch_no,
        position: mine.position,
        voter_id: mine.voter_id,
        tally: outcome.tally,
        consistency: outcome.consistency,
    })
}

/// What a verified election is checked with.
struct TallyCheck<'a> {
    evidence: &'a TallyEvidence,
    verifier: &'a dyn TallyVerifier,
    complaints: &'a dyn ComplaintVerifier,
    validator: Option<&'a dyn BallotValidator>,
    /// Complaints `(index, package digest, proof digest)` that `complaints` already accepted
    /// while fetching; only [`verify_verified_election`] fills it.
    approved: &'a BTreeSet<(u8, Digest, Digest)>,
}

/// The verified log a verified election's check leaves for the receipt check.
struct CountedView {
    log: Vec<LoggedPackage>,
    excluded: BTreeSet<Digest>,
    counted_empty: bool,
}

fn verify_inner(
    data: &ElectionData,
    trusted: &TrustedWardens,
    tally: Option<TallyCheck<'_>>,
) -> Result<(VerifiedOutcome, Option<CountedView>), VerifyError> {
    let vks = data
        .key_set
        .verify(trusted, None)
        .map_err(VerifyError::KeySet)?;
    let params = &vks.params;
    let eid = &params.election_id;
    params.check_census(&data.census)?;

    if data.manifest.election_id != *eid {
        return Err(VerifyError::WrongElection);
    }
    let head = verify_log(params, trusted, &vks.genesis, &data.log)?;
    if head != data.manifest.manifest_head {
        return Err(VerifyError::HeadMismatch { computed: head });
    }
    if u32::try_from(data.log.len()).ok() != Some(data.manifest.batch_count) {
        return Err(VerifyError::BatchCountMismatch {
            got: data.log.len(),
            expected: data.manifest.batch_count,
        });
    }
    let validator = tally
        .as_ref()
        .and_then(|t| t.validator)
        .filter(|_| params.verified());
    let logged = check_logged(params, data, validator)?;
    let manifest_head = data.manifest.manifest_head;
    let set = data
        .exclusions
        .set
        .as_ref()
        .ok_or(VerifyError::MissingExclusionSet)?;
    set.check()?;
    if set.election_id != *eid || set.manifest_head != manifest_head {
        return Err(VerifyError::ManifestHeadMismatch);
    }
    // A verified election excludes by Ready lists and complaints, checked with its evidence.
    if !params.verified() {
        let mut seen = BTreeSet::new();
        for r in &data.exclusions.frozen_reports {
            r.verify(params, trusted)?;
            if r.manifest_head != manifest_head {
                return Err(VerifyError::ManifestHeadMismatch);
            }
            if !seen.insert(r.index) {
                return Err(VerifyError::DuplicateReport(r.index));
            }
        }
        // The hub freezes `X` only with at least θ reports (D7.0); fewer means it skipped the rule.
        if seen.len() < usize::from(params.theta) {
            return Err(VerifyError::TooFewReports {
                got: seen.len(),
                theta: params.theta,
            });
        }
        let recomputed =
            ExclusionSet::from_reports(*eid, manifest_head, &data.exclusions.frozen_reports);
        if recomputed != *set {
            return Err(VerifyError::ExclusionNotUnion);
        }
    }

    let res = &data.result;
    let view = match tally {
        Some(check) if params.verified() => Some(check_tally_evidence(
            params, trusted, data, set, &check, logged,
        )?),
        Some(_) => return Err(VerifyError::NotVerifiedElection),
        None if params.verified() => return Err(VerifyError::TallyVerifierRequired),
        None => None,
    };
    for p in &res.partials {
        // A verified election's partials were checked with their proofs above.
        if view.is_none() {
            p.verify(params, trusted)?;
        }
        if p.manifest_head != manifest_head || p.exclusion_digest != set.exclusion_digest {
            return Err(VerifyError::InputsMismatch(p.index));
        }
    }
    for a in &res.abstains {
        a.verify(params, trusted)?;
        if a.manifest_head != manifest_head || a.exclusion_digest != set.exclusion_digest {
            return Err(VerifyError::InputsMismatch(a.index));
        }
    }

    let outcome = |tally: Vec<u64>, consistency| VerifiedOutcome {
        tally,
        consistency,
        excluded: set.excluded.len(),
        partials: res.partials.len(),
        state: res.state,
    };
    match res.state {
        ElectionState::Finished => {
            let published = res.result.as_ref().ok_or(VerifyError::MissingResult)?;
            // A certified empty counted set needs no partial: its tally is zero.
            let computed = match &view {
                Some(v) if v.counted_empty && res.partials.is_empty() => TallyOutcome {
                    tally: vec![0; usize::from(params.num_fields)],
                    consistency: Consistency::Consistent,
                },
                _ => tally_partials(params, &res.partials)?,
            };
            if published.election_id != *eid
                || published.tally != computed.tally
                || published.consistency != computed.consistency
            {
                return Err(VerifyError::ResultMismatch);
            }
            check_tally_bound(params, &data.log, &computed.tally)?;
            Ok((outcome(computed.tally, computed.consistency), view))
        }
        ElectionState::Failed(FailReason::Inconsistent) => {
            if res.result.is_some() {
                return Err(VerifyError::UnexpectedResult);
            }
            match tally_partials(params, &res.partials) {
                Err(TallyError::Inconsistent) => {
                    Ok((outcome(Vec::new(), Consistency::NoCrossCheck), view))
                }
                Err(e) => Err(e.into()),
                Ok(_) => Err(VerifyError::FailureNotProven),
            }
        }
        other => Err(VerifyError::NotVerifiable(other)),
    }
}

/// The logged packages, checked against the log and the census.
struct Logged {
    log: Vec<LoggedPackage>,
    parsed: HashMap<(u32, u32), Package>,
    by_digest: HashMap<Digest, (u32, u32)>,
}

/// Every logged batch against its `K` and `D_b`, every package eligible and logged once, and
/// with a `validator` every ballot proof; `data`'s log is already verified.
fn check_logged(
    params: &ElectionParams,
    data: &ElectionData,
    validator: Option<&dyn BallotValidator>,
) -> Result<Logged, VerifyError> {
    let eid = params.election_id;
    if data.batches.len() != data.log.len() {
        return Err(VerifyError::BatchCountMismatch {
            got: data.batches.len(),
            expected: data.manifest.batch_count,
        });
    }
    if validator.is_some()
        && data
            .batches
            .iter()
            .flatten()
            .any(|e| e.validity_proof.is_none())
    {
        return Err(VerifyError::MissingBallotProofs);
    }
    // `verify_inner` checked the census against `census_root`.
    let census = Census::new(data.census.iter().copied());
    let threads = wardens_protocol::parallel::threads(MAX_PROOF_THREADS);
    let mut log = Vec::new();
    let mut parsed: HashMap<(u32, u32), Package> = HashMap::new();
    let mut by_digest: HashMap<Digest, (u32, u32)> = HashMap::new();
    // D6.2: a package digest or `(voter_id, nonce)` appears once in the whole log; a replayed
    // earlier package would otherwise become its voter's last.
    let (mut digests_seen, mut nonces_seen) = (BTreeSet::new(), BTreeSet::new());
    for (entry, envelopes) in data.log.iter().zip(&data.batches) {
        let batch_no = entry.batch_no;
        let digests: Vec<Digest> = envelopes.iter().map(|e| pkg_digest(&e.package)).collect();
        if u32::try_from(envelopes.len()).ok() != Some(entry.k)
            || batch_digest(&eid, &digests) != entry.d_b
        {
            return Err(VerifyError::BatchDataMismatch(batch_no));
        }
        // The hub's and the wardens' admission check, on every logged package.
        let checked = wardens_protocol::parallel::map(envelopes, threads, |env| {
            let e = check_eligibility(params, &census, env).map_err(Fail::Ineligible)?;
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
            if !digests_seen.insert(digest) || !nonces_seen.insert((pkg.voter_id, pkg.nonce)) {
                return Err(VerifyError::RepeatedPackage { batch_no, position });
            }
            log.push(LoggedPackage {
                batch_no,
                position,
                voter_id: pkg.voter_id,
                digest,
            });
            by_digest.insert(digest, (batch_no, position));
            parsed.insert((batch_no, position), pkg);
        }
    }
    Ok(Logged {
        log,
        parsed,
        by_digest,
    })
}

/// Why a logged envelope fails the check.
enum Fail {
    Ineligible(AdmissionError),
    Proof(ValidityError),
}

/// The verified-election part of [`verify_verified_election_data`]; `data`'s log, manifest and
/// exclusion set are already verified.
fn check_tally_evidence(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    data: &ElectionData,
    set: &ExclusionSet,
    check: &TallyCheck<'_>,
    logged: Logged,
) -> Result<CountedView, VerifyError> {
    let (ev, verifier) = (check.evidence, check.verifier);
    let eid = params.election_id;
    let Logged {
        log,
        parsed,
        by_digest,
    } = logged;
    let req = ev
        .request
        .as_ref()
        .ok_or(VerifyError::MissingFreezeRequest)?;
    if req.manifest != data.manifest || req.set != *set {
        return Err(VerifyError::FreezeMismatch);
    }
    let cx = FreezeContext {
        params,
        trusted,
        log: &log,
    };
    let requested = req.check_lists(&cx)?;
    check_exclusions(params, data, req, check, &by_digest, &parsed)?;
    let cert = ev
        .certificate
        .as_ref()
        .ok_or(VerifyError::MissingFreezeCertificate)?;
    cert.verify(params, trusted)?;
    let excluded = set.as_set();
    let counted = select_counted(&log, &excluded);
    let csd = counted_set_digest(&eid, &counted);
    let want = Freeze {
        election_id: eid,
        batch_count: data.manifest.batch_count,
        manifest_head: data.manifest.manifest_head,
        exclusion_digest: set.exclusion_digest,
        counted_set_digest: csd,
    };
    if cert.freeze != want || requested != want {
        return Err(VerifyError::FreezeMismatch);
    }
    let res = &data.result;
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
        let i = p.index;
        let proof = ev
            .proofs
            .iter()
            .find(|(j, _)| *j == i)
            .map(|(_, b)| b.as_slice())
            .ok_or(VerifyError::MissingTallyProof(i))?;
        p.verify_proven(params, trusted, &csd, proof)?;
        let entries = counted
            .iter()
            .map(|c| {
                parsed
                    .get(&(c.batch_no, c.position))
                    .and_then(|pkg| TallyEntry::from_package(params, i, pkg))
                    .ok_or(VerifyError::Tally(TallyError::BadIndex(i)))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let sums = p.field_sums(params)?;
        verify_tally_proof(verifier, params, i, &csd, &entries, &sums, proof).map_err(|e| {
            VerifyError::TallyProof {
                index: i,
                reason: e.to_string(),
            }
        })?;
    }
    Ok(CountedView {
        log,
        excluded,
        counted_empty: counted.is_empty(),
    })
}

/// Every excluded package needs one valid complaint, enough for "excluded by a valid complaint"
/// (the rule that every complaint of a Ready is valid is the wardens' rule): one the same
/// checker accepted while fetching, or one held in `complaints`, checked here in parallel.
fn check_exclusions(
    params: &ElectionParams,
    data: &ElectionData,
    req: &FreezeRequest,
    check: &TallyCheck<'_>,
    by_digest: &HashMap<Digest, (u32, u32)>,
    parsed: &HashMap<(u32, u32), Package>,
) -> Result<(), VerifyError> {
    let (ev, verifier) = (check.evidence, check.complaints);
    let package = |d: &Digest| by_digest.get(d).and_then(|at| parsed.get(at));
    let mut to_check = Vec::new();
    for d in &req.set.excluded {
        let listings: Vec<(u8, &ReadyEntry)> = req
            .readys
            .iter()
            .filter_map(|r| r.entry(d).map(|e| (r.index, e)))
            .collect();
        if listings
            .iter()
            .any(|(i, e)| check.approved.contains(&(*i, e.digest, e.proof_digest)))
        {
            continue;
        }
        let held: Vec<(u8, ReadyEntry, &Vec<u8>)> = listings
            .into_iter()
            .filter_map(|(i, e)| ev.complaints.get(&(i, *d)).map(|p| (i, *e, p)))
            .collect();
        to_check.push((*d, held));
    }
    let threads =
        wardens_protocol::parallel::threads(wardens_protocol::validator::MAX_PROOF_THREADS);
    wardens_protocol::parallel::first_failure(&to_check, threads, |(d, held)| {
        let mut last = TallyError::BadComplaint {
            index: 0,
            digest: *d,
            reason: "no valid complaint for an excluded package".into(),
        };
        for (i, e, proof) in held {
            let ek = usize::from(*i)
                .checked_sub(1)
                .and_then(|k| data.key_set.keys.get(k))
                .map(|k| k.ek.as_slice())
                .ok_or(TallyError::BadIndex(*i))?;
            let Some(pkg) = package(d) else {
                break;
            };
            match check_entry(params, *i, e, ek, pkg, proof, Some(verifier)) {
                Ok(()) => return Ok(()),
                Err(err) => last = err,
            }
        }
        Err(last)
    })
    .map_err(|(_, e)| VerifyError::Tally(e))
}

/// No ballot proof bounds a voter's values, so a modified client can push a field tally past
/// what honest ballots allow. Each counted ballot adds at most `max_value` per field, and the
/// counted set holds at most one package per census member and at most every logged package,
/// so `tally[f] <= max_value * min(census_size, Σ K)`. The exact `|C|` would need every batch.
fn check_tally_bound(
    params: &ElectionParams,
    log: &[LogEntryInfo],
    tally: &[u64],
) -> Result<(), VerifyError> {
    let logged: u64 = log.iter().map(|e| u64::from(e.k)).sum();
    let counted = logged.min(u64::from(params.census_size));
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

/// Fetches everything from the hub and runs [`verify_election_data`].
pub async fn verify_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<VerifiedOutcome, SdkError> {
    let data = fetch_election_data(client, id).await?;
    Ok(verify_election_data(&data, trusted)?)
}

/// Fetches everything (ballot proofs too with a `validator`) and runs
/// [`verify_verified_election_data`]; each excluded package's complaint proof is checked with
/// `complaints` as it arrives and dropped, so no proof set is held in memory.
pub async fn verify_verified_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    verifier: &dyn TallyVerifier,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<VerifiedOutcome, SdkError> {
    let d = fetch_without_complaints(client, id, validator.is_some()).await?;
    let approved = match &d.evidence.request {
        Some(req) => check_fetched_complaints(client, id, &d.data, req, complaints).await?,
        None => BTreeSet::new(),
    };
    let check = TallyCheck {
        evidence: &d.evidence,
        verifier,
        complaints,
        validator,
        approved: &approved,
    };
    Ok(verify_inner(&d.data, trusted, Some(check)).map(|(o, _)| o)?)
}

/// Offline data for [`verify_verified_election_data`] and [`verify_ballot_counted`], holding one
/// complaint proof per listing of each excluded package (the `_online` checks stream them).
/// `ballot_proofs` also fetches every ballot proof; nothing here is trusted before verification.
pub async fn fetch_verified_election_data(
    client: &HubClient,
    id: &ElectionId,
    ballot_proofs: bool,
) -> Result<VerifiedElectionData, SdkError> {
    let mut d = fetch_without_complaints(client, id, ballot_proofs).await?;
    if let Some(req) = &d.evidence.request {
        for digest in &req.set.excluded {
            for r in req.readys.iter().filter(|r| r.entry(digest).is_some()) {
                // A listing the hub cannot serve is skipped; another may prove the exclusion.
                if let Ok(proof) = client.complaint(id, r.index, digest).await {
                    d.evidence.complaints.insert((r.index, *digest), proof);
                }
            }
        }
    }
    Ok(d)
}

/// [`fetch_verified_election_data`] without any complaint proof.
async fn fetch_without_complaints(
    client: &HubClient,
    id: &ElectionId,
    ballot_proofs: bool,
) -> Result<VerifiedElectionData, SdkError> {
    let data = fetch_data(client, id, ballot_proofs).await?;
    let freeze = client.freeze(id).await?;
    let request = match freeze.summary {
        Some(summary) => {
            let mut readys = Vec::with_capacity(summary.ready_indices.len());
            for &i in &summary.ready_indices {
                readys.push(client.ready(id, i).await?);
            }
            Some(summary.with_readys(readys).ok_or(SdkError::InvalidInput(
                "hub served Ready messages of other indices",
            ))?)
        }
        None => None,
    };
    let mut proofs = Vec::new();
    for p in &data.result.partials {
        if let Some(proof) = client.tally_proof(id, p.index).await? {
            proofs.push((p.index, proof));
        }
    }
    Ok(VerifiedElectionData {
        data,
        evidence: TallyEvidence {
            request,
            complaints: BTreeMap::new(),
            certificate: freeze.certificate,
            proofs,
        },
    })
}

/// Complaint proofs checked at once by [`verify_verified_election`].
const COMPLAINT_WINDOW: usize = 8;

/// One valid complaint per excluded package: fetched (trying the next listing Ready if one
/// fails), checked against the served package bytes and the key set, dropped. The result is
/// trusted only by the verification that uses the same checker in the same call.
async fn check_fetched_complaints(
    client: &HubClient,
    id: &ElectionId,
    data: &ElectionData,
    req: &FreezeRequest,
    verifier: &dyn ComplaintVerifier,
) -> Result<BTreeSet<(u8, Digest, Digest)>, SdkError> {
    let params = &data.key_set.params;
    let mut bytes_of: HashMap<Digest, &[u8]> = HashMap::new();
    for e in data.batches.iter().flatten() {
        bytes_of.insert(pkg_digest(&e.package), &e.package);
    }
    // Candidates per excluded package, in Ready order.
    let mut pending: Vec<(Digest, Vec<(u8, ReadyEntry)>)> = req
        .set
        .excluded
        .iter()
        .map(|d| {
            let c = req
                .readys
                .iter()
                .filter_map(|r| r.entry(d).map(|e| (r.index, *e)))
                .collect();
            (*d, c)
        })
        .collect();
    let mut checked = BTreeSet::new();
    let bytes_of = &bytes_of;
    while !pending.is_empty() {
        let take = pending.len().min(COMPLAINT_WINDOW);
        let window: Vec<_> = pending.drain(..take).collect();
        let fetched = futures_util::future::join_all(window.iter().map(|(d, c)| async move {
            match c.first() {
                Some((i, _)) => client.complaint(id, *i, d).await.ok(),
                None => None,
            }
        }))
        .await;
        let results: Vec<bool> = std::thread::scope(|s| {
            let handles: Vec<_> = window
                .iter()
                .zip(&fetched)
                .map(|((d, c), proof)| {
                    s.spawn(move || {
                        let (Some((i, e)), Some(proof), Some(bytes)) =
                            (c.first(), proof.as_ref(), bytes_of.get(d))
                        else {
                            return false;
                        };
                        let Ok(pkg) = wardens_protocol::package::parse_package(params, bytes)
                        else {
                            return false;
                        };
                        let Some(ek) = usize::from(*i)
                            .checked_sub(1)
                            .and_then(|k| data.key_set.keys.get(k))
                        else {
                            return false;
                        };
                        check_entry(params, *i, e, &ek.ek, &pkg, proof, Some(verifier)).is_ok()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or(false))
                .collect()
        });
        for ((d, mut c), ok) in window.into_iter().zip(results) {
            if ok {
                if let Some((i, e)) = c.first() {
                    checked.insert((*i, e.digest, e.proof_digest));
                }
            } else if c.len() > 1 {
                c.remove(0);
                pending.push((d, c));
            }
            // With no candidate left the verification reports the package as unproven.
        }
    }
    Ok(checked)
}

/// Checks the complaint that rejected a submitted package (`PackageStatus::Rejected`): `index`
/// proved that its share of `package` does not open, against its key in the verified key set.
pub fn verify_rejection(
    keys: &wardens_protocol::ceremony::VerifiedKeySet,
    package: &[u8],
    index: u8,
    proof: &[u8],
    verifier: &dyn ComplaintVerifier,
) -> Result<(), VerifyError> {
    let params = &keys.params;
    let pkg = parse_package(params, package).map_err(|_| VerifyError::MalformedPackage {
        batch_no: 0,
        position: 0,
    })?;
    let ek = usize::from(index)
        .checked_sub(1)
        .and_then(|k| keys.eks.get(k))
        .ok_or(TallyError::BadIndex(index))?;
    wardens_protocol::complaint::verify_complaint(
        Some(verifier),
        params,
        index,
        &ek.to_bytes(),
        &pkg,
        proof,
    )
    .map_err(|e| {
        VerifyError::Tally(TallyError::BadComplaint {
            index,
            digest: pkg_digest(package),
            reason: e.to_string(),
        })
    })
}

/// The [`ElectionData`] of a closed election, as served.
pub async fn fetch_election_data(
    client: &HubClient,
    id: &ElectionId,
) -> Result<ElectionData, SdkError> {
    fetch_data(client, id, false).await
}

/// [`fetch_election_data`], every batch with its ballot proofs when `ballot_proofs`.
async fn fetch_data(
    client: &HubClient,
    id: &ElectionId,
    ballot_proofs: bool,
) -> Result<ElectionData, SdkError> {
    let info = client.election(id).await?;
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    if key_set.params.election_id != *id {
        return Err(VerifyError::WrongElection.into());
    }
    let manifest = client
        .manifest(id)
        .await?
        .ok_or(SdkError::InvalidInput("election has no manifest yet"))?;
    let log = client.log(id).await?.entries;
    let mut batches = Vec::with_capacity(log.len());
    for e in &log {
        batches.push(if ballot_proofs {
            client.batch(id, e.batch_no).await?.envelopes
        } else {
            client.batch_packages(id, e.batch_no).await?.envelopes
        });
    }
    let data = ElectionData {
        key_set,
        census: client.census(id).await?,
        log,
        batches,
        manifest,
        exclusions: client.exclusions(id).await?,
        result: client.result(id).await?,
    };
    Ok(data)
}

/// D6.9 offline: validate `params` against `trusted` (D2), recompute `D_b` from `packages`,
/// check the quorum of distinct valid acks, and check that `log` holds an entry with the
/// certificate's position, `prev_head`, `D_b` and `K`. The params come from the caller, so they
/// are validated first: an ack carries no index in its signed body, and a committee that lists
/// one warden twice, or a quorum of 0, would let one signature (or none) pass as a quorum.
pub fn verify_certificate_offline(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    cert: &CustodyCertificate,
    packages: &[Vec<u8>],
    log: &[LogEntryInfo],
) -> Result<(), VerifyError> {
    params.validate(trusted, None)?;
    cert.verify_with_packages(params, trusted, packages)?;
    verify_cert_in_log(cert, log)?;
    Ok(())
}
