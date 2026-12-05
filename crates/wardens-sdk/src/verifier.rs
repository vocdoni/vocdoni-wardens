//! Independent election verification (D7.7), the verified-election tally and voter checks
//! (README "Verified tally") and offline certificate checking (D6.9). Everything is checked
//! against the caller's `TrustedWardens`; the hub or a mirror is just a data source.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use wardens_protocol::batch::{
    CustodyCertificate, LogEntryInfo, batch_digest, package_digests, verify_cert_in_log, verify_log,
};
use wardens_protocol::ceremony::ElectionKeySet;
use wardens_protocol::complaint::ComplaintVerifier;
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{
    Freeze, FreezeCertificate, FreezeContext, FreezeRequest, counted_set_digest,
};
use wardens_protocol::package::{Package, parse_package};
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Consistency, ExclusionSet, FinalManifest, LoggedPackage, TallyOutcome, select_counted,
    tally_partials,
};
use wardens_protocol::tally_proof::{TallyEntry, TallyVerifier, verify_tally_proof};
use wardens_protocol::validator::{BallotValidator, check_verified_batch};
use wardens_protocol::wire::{ExclusionsResponse, ResultResponse};
use wardens_protocol::{Digest, ElectionId, VoterId};

use crate::client::HubClient;
use crate::error::{NotCounted, ReceiptError, SdkError, VerifyError};

/// Everything D7.7 needs, as served by the hub.
#[derive(Clone, Debug)]
pub struct ElectionData {
    pub key_set: ElectionKeySet,
    pub census: Vec<VoterId>,
    pub log: Vec<LogEntryInfo>,
    pub manifest: FinalManifest,
    pub exclusions: ExclusionsResponse,
    pub result: ResultResponse,
}

/// What a verified election adds to [`ElectionData`].
#[derive(Clone, Debug)]
pub struct TallyEvidence {
    /// The freeze request: the Ready messages whose lists make the exclusion set.
    pub request: Option<FreezeRequest>,
    /// The complaint proof of every `(index, package digest)` the request's Ready messages list.
    pub complaints: BTreeMap<(u8, Digest), Vec<u8>>,
    pub certificate: Option<FreezeCertificate>,
    /// The packages of every logged batch, in log order.
    pub batches: Vec<Vec<Vec<u8>>>,
    /// The tally proof of each published partial, by index.
    pub proofs: Vec<(u8, Vec<u8>)>,
    /// The ballot proofs of every logged batch, as `batches`, when fetched for an audit.
    pub ballot_proofs: Option<Vec<Vec<Vec<u8>>>>,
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

/// D7.7, pure:
/// 1. key set (D5.5) -> genesis; 2. census against `census_root`; 3. log chain from genesis to
///    `manifest_head` and `batch_count`; 4. at least θ distinct valid frozen reports, and `X` =
///    their union; 5. every partial and abstain verifies over `(manifest_head,
///    exclusion_digest)`; 6. the tally recomputed from the partials equals the published result
///    and no field exceeds `max_value` times the counted-set bound (or, for
///    `Failed(Inconsistent)`, the partials really are inconsistent and no result exists).
///    A verified election is refused here: see [`verify_verified_election_data`].
pub fn verify_election_data(
    data: &ElectionData,
    trusted: &TrustedWardens,
) -> Result<VerifiedOutcome, VerifyError> {
    verify_inner(data, trusted, None).map(|(o, _)| o)
}

/// [`verify_election_data`] of a verified election: every logged package against `D_b`, the
/// freeze request (a quorum of valid Ready messages, every complaint checked with `complaints`,
/// `X` their union), the quorum certificate over the counted set recomputed, one record per
/// index, and every partial's proven signature and tally proof over entries rebuilt from the
/// packages. With a `validator`, every logged package's ballot proof too, instead of trusting
/// the wardens that checked them.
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
    if d.data.key_set.params != *expected {
        return Err(VerifyError::ParamsMismatch.into());
    }
    if !expected.verified() {
        return Err(VerifyError::NotVerifiedElection.into());
    }
    let check = TallyCheck {
        evidence: &d.evidence,
        verifier,
        complaints,
        validator,
    };
    let (outcome, view) = verify_inner(&d.data, trusted, Some(check))?;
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
        Some(check) if params.verified() => {
            Some(check_tally_evidence(params, trusted, data, set, &check)?)
        }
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
                    Ok((outcome(Vec::new(), Consistency::Unchecked), view))
                }
                Err(e) => Err(e.into()),
                Ok(_) => Err(VerifyError::FailureNotProven),
            }
        }
        other => Err(VerifyError::NotVerifiable(other)),
    }
}

/// The verified-election part of [`verify_verified_election_data`]; `data`'s log, manifest and
/// exclusion set are already verified.
fn check_tally_evidence(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    data: &ElectionData,
    set: &ExclusionSet,
    check: &TallyCheck<'_>,
) -> Result<CountedView, VerifyError> {
    let (ev, verifier) = (check.evidence, check.verifier);
    let eid = params.election_id;
    if ev.batches.len() != data.log.len() {
        return Err(VerifyError::BatchCountMismatch {
            got: ev.batches.len(),
            expected: data.manifest.batch_count,
        });
    }
    if let Some(validator) = check.validator {
        let proofs = ev
            .ballot_proofs
            .as_ref()
            .filter(|p| p.len() == ev.batches.len())
            .ok_or(VerifyError::MissingBallotProofs)?;
        for ((entry, packages), proofs) in data.log.iter().zip(&ev.batches).zip(proofs) {
            check_verified_batch(params, Some(validator), packages, proofs).map_err(|e| {
                VerifyError::BallotProof {
                    batch_no: entry.batch_no,
                    reason: e.to_string(),
                }
            })?;
        }
    }
    let mut log = Vec::new();
    let mut parsed: HashMap<(u32, u32), Package> = HashMap::new();
    let mut by_digest: HashMap<Digest, (u32, u32)> = HashMap::new();
    // D6.2: a package digest or `(voter_id, nonce)` appears once in the whole log; a replayed
    // earlier package would otherwise become its voter's last.
    let (mut digests_seen, mut nonces_seen) = (BTreeSet::new(), BTreeSet::new());
    for (entry, packages) in data.log.iter().zip(&ev.batches) {
        let digests = package_digests(packages);
        if u32::try_from(packages.len()).ok() != Some(entry.k)
            || batch_digest(&eid, &digests) != entry.d_b
        {
            return Err(VerifyError::BatchDataMismatch(entry.batch_no));
        }
        for (pos, (bytes, digest)) in packages.iter().zip(digests).enumerate() {
            let position =
                u32::try_from(pos).map_err(|_| VerifyError::BatchDataMismatch(entry.batch_no))?;
            let batch_no = entry.batch_no;
            let pkg = parse_package(params, bytes)
                .map_err(|_| VerifyError::MalformedPackage { batch_no, position })?;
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
    let req = ev
        .request
        .as_ref()
        .ok_or(VerifyError::MissingFreezeRequest)?;
    if req.manifest != data.manifest || req.set != *set {
        return Err(VerifyError::FreezeMismatch);
    }
    let eks: Vec<Vec<u8>> = data.key_set.keys.iter().map(|k| k.ek.clone()).collect();
    let listed: BTreeMap<Digest, Package> = req
        .listed()
        .filter_map(|(_, d)| {
            let pkg = parsed.get(by_digest.get(&d)?)?;
            Some((d, pkg.clone()))
        })
        .collect();
    let cx = FreezeContext {
        params,
        trusted,
        eks: &eks,
        log: &log,
        packages: &listed,
        proofs: &ev.complaints,
        verifier: Some(check.complaints),
    };
    let requested = req.check(&cx)?;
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

/// Fetches everything, every logged package, complaint and tally proof included (and the
/// ballot proofs when `validator` is given), and runs [`verify_verified_election_data`].
pub async fn verify_verified_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    verifier: &dyn TallyVerifier,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<VerifiedOutcome, SdkError> {
    let d = fetch_verified_election_data(client, id, validator.is_some()).await?;
    Ok(verify_verified_election_data(
        &d, trusted, verifier, complaints, validator,
    )?)
}

/// What [`verify_verified_election_data`] and [`verify_ballot_counted`] check, from the hub
/// or any mirror serving its API; `ballot_proofs` also fetches every package's ballot proof.
/// Nothing here is trusted before those checks.
pub async fn fetch_verified_election_data(
    client: &HubClient,
    id: &ElectionId,
    ballot_proofs: bool,
) -> Result<VerifiedElectionData, SdkError> {
    let data = fetch_election_data(client, id).await?;
    let mut batches = Vec::with_capacity(data.log.len());
    let mut all_proofs = Vec::new();
    for e in &data.log {
        if ballot_proofs {
            let b = client.batch(id, e.batch_no).await?;
            batches.push(b.packages);
            all_proofs.push(b.proofs);
        } else {
            batches.push(client.batch_packages(id, e.batch_no).await?.packages);
        }
    }
    let freeze = client.freeze(id).await?;
    let mut complaints = BTreeMap::new();
    if let Some(req) = &freeze.request {
        for (i, d) in req.listed() {
            complaints.insert((i, d), client.complaint(id, i, &d).await?);
        }
    }
    let mut proofs = Vec::new();
    for p in &data.result.partials {
        if let Some(proof) = client.tally_proof(id, p.index).await? {
            proofs.push((p.index, proof));
        }
    }
    Ok(VerifiedElectionData {
        data,
        evidence: TallyEvidence {
            request: freeze.request,
            complaints,
            certificate: freeze.certificate,
            batches,
            proofs,
            ballot_proofs: ballot_proofs.then_some(all_proofs),
        },
    })
}

/// The [`ElectionData`] of a closed election, as served.
pub async fn fetch_election_data(
    client: &HubClient,
    id: &ElectionId,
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
    let data = ElectionData {
        key_set,
        census: client.census(id).await?,
        log: client.log(id).await?.entries,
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
