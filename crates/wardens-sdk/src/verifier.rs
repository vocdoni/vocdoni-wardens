//! Independent election verification (D7.7), the verified-election tally and voter checks
//! (README "Verified tally") and offline certificate checking (D6.9). Everything is checked
//! against the caller's `TrustedWardens`; the hub or a mirror is just a data source.
use std::collections::{BTreeMap, BTreeSet, HashMap};

use wardens_protocol::batch::{
    CustodyCertificate, LogEntryInfo, batch_digest, package_digests, verify_cert_in_log, verify_log,
};
use wardens_protocol::ceremony::{ElectionKeySet, FlagKeyAck};
use wardens_protocol::complaint::{ComplaintVerifier, ReadyEntry, check_entry};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{FreezeCertificate, FreezeContext, FreezeRequest};
use wardens_protocol::package::pkg_digest;
use wardens_protocol::package::{Package, parse_package};
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_protocol::selection::{
    SelectionEntry, SelectionOutput, SelectionStatement, SelectionVerifier,
};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::{
    Consistency, ExclusionSet, FinalManifest, LoggedPackage, tally_partials,
};
use wardens_protocol::tally_proof::{
    FlaggedEntry, TallyEntry, TallyVerifier, ZeroEntry, verify_tally_proof,
};
use wardens_protocol::validator::{BallotValidator, check_verified_batch};
use wardens_protocol::wire::{ExclusionsResponse, ResultResponse};
use wardens_protocol::zero::{ZeroPackage, ZeroVerifier};
use wardens_protocol::{Digest, ElectionId, VoterId};

use crate::client::HubClient;
use crate::error::{ReceiptError, SdkError, VerifyError};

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
    /// Complaint proofs held in memory by `(index, package digest)`: one per excluded package
    /// is enough. Offline data carries them here.
    pub complaints: BTreeMap<(u8, Digest), Vec<u8>>,
    /// Complaints [`fetch_verified_election_data`] fetched, checked and dropped, one per
    /// excluded package: `(index, package digest, proof digest)`.
    pub checked_complaints: CheckedComplaints,
    pub certificate: Option<FreezeCertificate>,
    /// The packages of every logged batch, in log order.
    pub batches: Vec<Vec<Vec<u8>>>,
    /// The tally proof of each published partial, by index.
    pub proofs: Vec<(u8, Vec<u8>)>,
    /// The ballot proofs of every logged batch, as `batches`, when fetched for an audit.
    pub ballot_proofs: Option<Vec<Vec<Vec<u8>>>>,
    /// The sorted dummy voter ids (`dummy_root`).
    pub dummies: Vec<VoterId>,
    /// Every warden's signed flag-key tag.
    pub flag_keys: Vec<FlagKeyAck>,
    /// Every dealer's zero package.
    pub zero_packages: Vec<ZeroPackage>,
    /// The hub's published selection.
    pub selection: Option<SelectionOutput>,
}

/// Complaints [`fetch_verified_election_data`] checked and dropped, by `(index, package digest,
/// proof digest)`. Only that function makes a non-empty one, bound to the election, the
/// manifest, the exclusion set and the verifier it used; anywhere else it counts for nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckedComplaints {
    binding: Option<Digest>,
    set: BTreeSet<(u8, Digest, Digest)>,
}

impl CheckedComplaints {
    fn binding(
        params: &ElectionParams,
        manifest: &FinalManifest,
        set: &ExclusionSet,
        verifier: &dyn ComplaintVerifier,
    ) -> Digest {
        // The verifier's address: the same object must check what it vouched for. Zero-sized
        // verifiers may share one, and wrapping it in between fails closed (L3).
        let addr = std::ptr::from_ref(verifier).cast::<()>() as usize as u64;
        wardens_crypto::h(
            "sdk-checked-complaints",
            &[
                &params.digest(),
                &manifest.manifest_head,
                &set.exclusion_digest,
                &addr.to_le_bytes(),
            ],
        )
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// The proof systems a verified election is checked with; `validator` also re-checks every
/// ballot proof instead of trusting the wardens that checked them.
#[derive(Clone, Copy)]
pub struct Verifiers<'a> {
    pub tally: &'a dyn TallyVerifier,
    pub complaints: &'a dyn ComplaintVerifier,
    pub selection: &'a dyn SelectionVerifier,
    pub zero: &'a dyn ZeroVerifier,
    pub validator: Option<&'a dyn BallotValidator>,
}

#[derive(Clone, Debug)]
pub struct VerifiedElectionData {
    pub data: ElectionData,
    pub evidence: TallyEvidence,
}

/// Where a receipt's package stands in a verified tally (hidden revotes: whether it counts
/// depends on later packages of the same voter, which only the selection proof sees).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BallotInclusion {
    /// Logged and outside `X`: an entry of the selection, so it counts unless the same voter
    /// sent a later one.
    Included {
        batch_no: u32,
        position: u32,
        tally: Vec<u64>,
        consistency: Consistency,
    },
    /// Logged, and in `X`: a warden proved it unopenable with a valid complaint.
    Excluded,
    /// Not in the verified log.
    NotFound,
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

/// [`verify_election_data`] of a verified election, every check of README "Verification": log
/// against `D_b`, zero packages, freeze request and complaints, selection proof, certificate,
/// and each partial's tally proof v2 over entries and flags it rebuilds.
pub fn verify_verified_election_data(
    d: &VerifiedElectionData,
    trusted: &TrustedWardens,
    verifiers: &Verifiers<'_>,
) -> Result<VerifiedOutcome, VerifyError> {
    let check = TallyCheck {
        evidence: &d.evidence,
        verifiers,
    };
    verify_inner(&d.data, trusted, Some(check)).map(|(o, _)| o)
}

/// "My ballot is in the tally input": [`verify_verified_election_data`] with the params pinned
/// to `expected`, then where `receipt` stands. No handle opening is needed; the selection proof
/// shows that each voter's last logged entry outside `X` (by the hub's intake order) counts.
pub fn verify_ballot_included(
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
    d: &VerifiedElectionData,
    verifiers: &Verifiers<'_>,
) -> Result<BallotInclusion, ReceiptError> {
    if d.data.key_set.params != *expected {
        return Err(VerifyError::ParamsMismatch.into());
    }
    if !expected.verified() {
        return Err(VerifyError::NotVerifiedElection.into());
    }
    let check = TallyCheck {
        evidence: &d.evidence,
        verifiers,
    };
    let (outcome, view) = verify_inner(&d.data, trusted, Some(check))?;
    if outcome.state != ElectionState::Finished {
        return Err(ReceiptError::NoTally(outcome.state));
    }
    let view = view.ok_or(VerifyError::TallyVerifierRequired)?;
    let Some(mine) = view.log.iter().find(|p| p.digest == *receipt) else {
        return Ok(BallotInclusion::NotFound);
    };
    if view.excluded.contains(receipt) {
        return Ok(BallotInclusion::Excluded);
    }
    Ok(BallotInclusion::Included {
        batch_no: mine.batch_no,
        position: mine.position,
        tally: outcome.tally,
        consistency: outcome.consistency,
    })
}

/// What a verified election is checked with.
struct TallyCheck<'a> {
    evidence: &'a TallyEvidence,
    verifiers: &'a Verifiers<'a>,
}

/// The verified log a verified election's check leaves for the receipt check.
struct CountedView {
    log: Vec<LoggedPackage>,
    excluded: BTreeSet<Digest>,
    n_selected: u32,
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
            let computed = tally_partials(params, &res.partials)?;
            if published.election_id != *eid
                || published.tally != computed.tally
                || published.consistency != computed.consistency
            {
                return Err(VerifyError::ResultMismatch);
            }
            let logged: u64 = data.log.iter().map(|e| u64::from(e.k)).sum();
            // Verified: exactly n_selected ballots count (RH2).
            let counted = match &view {
                Some(v) => u64::from(v.n_selected),
                None => logged.min(u64::from(params.census_size)),
            };
            check_tally_bound(params, counted, &computed.tally)?;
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
    let (ev, vs) = (check.evidence, check.verifiers);
    let eid = params.election_id;
    if ev.batches.len() != data.log.len() {
        return Err(VerifyError::BatchCountMismatch {
            got: ev.batches.len(),
            expected: data.manifest.batch_count,
        });
    }
    if let Some(validator) = vs.validator {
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
    // D6.2: a package digest or `(handle, nonce)` appears once in the whole log; a replayed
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
            if !digests_seen.insert(digest) || !nonces_seen.insert((pkg.handle, pkg.nonce)) {
                return Err(VerifyError::RepeatedPackage { batch_no, position });
            }
            log.push(LoggedPackage {
                batch_no,
                position,
                voter_id: pkg.handle,
                digest,
            });
            by_digest.insert(digest, (batch_no, position));
            parsed.insert((batch_no, position), pkg);
        }
    }
    let zero = check_zero_packages(params, trusted, data, ev, vs.zero)?;
    let zero_digests: Vec<(u8, Digest)> = zero.iter().map(|(d, p, _)| (*d, *p)).collect();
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
        zero: &zero_digests,
    };
    let requested = req.check_lists(&cx)?;
    let zero_parsed: HashMap<Digest, Package> =
        zero.into_iter().map(|(_, d, (_, pkg))| (d, pkg)).collect();
    // Every listable package by digest: the logged ones and the zero packages.
    let listable: HashMap<Digest, &Package> = by_digest
        .iter()
        .filter_map(|(d, at)| parsed.get(at).map(|p| (*d, p)))
        .chain(zero_parsed.iter().map(|(d, p)| (*d, p)))
        .collect();
    check_exclusions(params, data, req, ev, vs.complaints, &listable)?;
    let excluded = set.as_set();
    let output = ev.selection.as_ref().ok_or(VerifyError::MissingSelection)?;
    let tags = flag_tags(params, trusted, &ev.flag_keys)?;
    params.check_rolls(&data.census, &ev.dummies)?;
    let entries: Vec<SelectionEntry> = log
        .iter()
        .map(|p| SelectionEntry {
            handle: p.voter_id,
            excluded: excluded.contains(&p.digest),
        })
        .collect();
    let st = SelectionStatement {
        params,
        entries: &entries,
        census: &data.census,
        dummies: &ev.dummies,
        flag_tags: &tags,
    };
    req.check_selection(&st, output, vs.selection)?;
    let cert = ev
        .certificate
        .as_ref()
        .ok_or(VerifyError::MissingFreezeCertificate)?;
    cert.verify(params, trusted)?;
    if cert.freeze != requested {
        return Err(VerifyError::FreezeMismatch);
    }
    let fd = requested.digest();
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
        p.verify_proven(params, trusted, &fd, proof)?;
        let bad = || VerifyError::Tally(TallyError::BadIndex(i));
        let mut flagged = Vec::new();
        for (k, l) in log.iter().enumerate() {
            if excluded.contains(&l.digest) {
                continue;
            }
            let entry = parsed
                .get(&(l.batch_no, l.position))
                .and_then(|pkg| TallyEntry::from_package(params, i, pkg))
                .ok_or_else(bad)?;
            flagged.push(FlaggedEntry {
                k: u32::try_from(k).map_err(|_| bad())?,
                entry,
                flag: output.flag(params.nu, k, i).ok_or_else(bad)?,
            });
        }
        let zero_entries = req
            .zero_set
            .iter()
            .map(|(dealer, d)| {
                zero_parsed
                    .get(d)
                    .and_then(|pkg| ZeroEntry::from_package(params, i, *dealer, pkg))
                    .ok_or_else(bad)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let flag_tag = usize::from(i)
            .checked_sub(1)
            .and_then(|k| tags.get(k))
            .ok_or_else(bad)?;
        let statement = wardens_protocol::tally_proof::TallyStatement {
            params,
            index: i,
            freeze_digest: &fd,
            entries: &flagged,
            zero_entries: &zero_entries,
            flag_tag,
        };
        let sums = p.field_sums(params)?;
        verify_tally_proof(vs.tally, &statement, &sums, proof).map_err(|e| {
            VerifyError::TallyProof {
                index: i,
                reason: e.to_string(),
            }
        })?;
    }
    Ok(CountedView {
        log,
        excluded,
        n_selected: requested.n_selected,
    })
}

/// Every dealer's zero package: exactly one per committee index, signed by it under its zero
/// handle, with a zero proof the verifier accepts. Returns `(dealer, digest, (dealer, parsed))`.
#[allow(clippy::type_complexity)]
fn check_zero_packages(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    data: &ElectionData,
    ev: &TallyEvidence,
    verifier: &dyn ZeroVerifier,
) -> Result<Vec<(u8, Digest, (u8, Package))>, VerifyError> {
    let eks: Vec<Vec<u8>> = data.key_set.keys.iter().map(|k| k.ek.clone()).collect();
    let mut out: Vec<(u8, Digest, (u8, Package))> = Vec::with_capacity(ev.zero_packages.len());
    for z in &ev.zero_packages {
        if out.iter().any(|(d, _, _)| *d == z.dealer) {
            return Err(VerifyError::ZeroPackages("two for one dealer".into()));
        }
        let pkg = z.check(params, trusted)?;
        verifier
            .verify(params, z.dealer, &eks, &z.package, &z.proof)
            .map_err(|e| VerifyError::ZeroPackages(e.to_string()))?;
        out.push((z.dealer, z.digest(), (z.dealer, pkg)));
    }
    if out.len() != usize::from(params.nu) {
        return Err(VerifyError::ZeroPackages("one is missing".into()));
    }
    out.sort_by_key(|(d, _, _)| *d);
    Ok(out)
}

/// Every warden's flag-key tag from its signed ack, in index order.
fn flag_tags(
    params: &ElectionParams,
    trusted: &TrustedWardens,
    acks: &[FlagKeyAck],
) -> Result<Vec<Digest>, VerifyError> {
    if acks.len() > usize::from(params.nu) {
        return Err(VerifyError::FlagKeys);
    }
    let mut tags = vec![None; usize::from(params.nu)];
    for a in acks {
        a.verify(params, trusted)
            .map_err(|_| VerifyError::FlagKeys)?;
        let slot = usize::from(a.index)
            .checked_sub(1)
            .and_then(|i| tags.get_mut(i))
            .ok_or(TallyError::BadIndex(a.index))?;
        if slot.is_some_and(|t| t != a.tag) {
            return Err(VerifyError::FlagKeys);
        }
        *slot = Some(a.tag);
    }
    tags.into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(VerifyError::FlagKeys)
}

/// Every excluded package needs one valid complaint/// Every excluded package needs one valid complaint, enough for "excluded by a valid complaint"
/// (the rule that every complaint of a Ready is valid is the wardens' rule): one checked while
/// fetching (`checked_complaints`) or one held in `complaints`, checked here in parallel.
fn check_exclusions(
    params: &ElectionParams,
    data: &ElectionData,
    req: &FreezeRequest,
    ev: &TallyEvidence,
    verifier: &dyn ComplaintVerifier,
    listable: &HashMap<Digest, &Package>,
) -> Result<(), VerifyError> {
    let package = |d: &Digest| listable.get(d).copied();
    let bound = CheckedComplaints::binding(params, &data.manifest, &req.set, verifier);
    let fetched = &ev.checked_complaints;
    let checked =
        |k: &(u8, Digest, Digest)| fetched.binding == Some(bound) && fetched.set.contains(k);
    let mut to_check = Vec::new();
    for d in &req.set.excluded {
        let listings: Vec<(u8, &ReadyEntry)> = req
            .readys
            .iter()
            .filter_map(|r| r.entry(d).map(|e| (r.index, e)))
            .collect();
        if listings
            .iter()
            .any(|(i, e)| checked(&(*i, e.digest, e.proof_digest)))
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
/// counted set holds at most one package per census member and at most every logged package
/// (verified: exactly `n_selected`), so `tally[f] <= max_value * counted`.
fn check_tally_bound(
    params: &ElectionParams,
    counted: u64,
    tally: &[u64],
) -> Result<(), VerifyError> {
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

/// Fetches everything, every logged package, zero package, complaint, the selection and every
/// tally proof included (and the ballot proofs when a validator is given), and runs
/// [`verify_verified_election_data`].
pub async fn verify_verified_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    verifiers: &Verifiers<'_>,
) -> Result<VerifiedOutcome, SdkError> {
    let d = fetch_verified_election_data(
        client,
        id,
        trusted,
        verifiers.validator.is_some(),
        verifiers.complaints,
    )
    .await?;
    Ok(verify_verified_election_data(&d, trusted, verifiers)?)
}

/// What [`verify_verified_election_data`] and [`verify_ballot_included`] check, from the hub
/// or any mirror serving its API; `ballot_proofs` also fetches every package's ballot proof.
/// The key set, log and manifest are authenticated against `trusted` before anything they name
/// is fetched, within the protocol's caps. For each excluded package one complaint proof is
/// fetched, checked with `complaints` and dropped, so no proof set is held in memory.
pub async fn fetch_verified_election_data(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    ballot_proofs: bool,
    complaints: &dyn ComplaintVerifier,
) -> Result<VerifiedElectionData, SdkError> {
    let data = fetch_election_data(client, id).await?;
    authenticate(&data, trusted)?;
    let nu = usize::from(data.key_set.params.nu);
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
    let request = match freeze.summary {
        Some(summary) => {
            let distinct: BTreeSet<_> = summary.ready_indices.iter().collect();
            if summary.ready_indices.len() > nu || distinct.len() != summary.ready_indices.len() {
                return Err(SdkError::InvalidInput("more Ready indices than wardens"));
            }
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
    let mut zero_packages = Vec::with_capacity(nu);
    for dealer in 1..=data.key_set.params.nu {
        zero_packages.push(client.zero_package(id, dealer).await?);
    }
    let checked_complaints = match &request {
        Some(req) => CheckedComplaints {
            binding: Some(CheckedComplaints::binding(
                &data.key_set.params,
                &data.manifest,
                &req.set,
                complaints,
            )),
            set: check_fetched_complaints(
                client,
                id,
                &data,
                &batches,
                &zero_packages,
                req,
                complaints,
            )
            .await?,
        },
        None => CheckedComplaints::default(),
    };
    let rolls = client.rolls(id).await?;
    if rolls.census != data.census {
        return Err(SdkError::InvalidInput("hub served two census lists"));
    }
    let flag_keys = client.election(id).await?.flag_keys;
    if flag_keys.len() > nu || data.result.partials.len() > nu {
        return Err(SdkError::InvalidInput(
            "more flag-key acks or partials than wardens",
        ));
    }
    let selection = client.selection(id).await?;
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
            checked_complaints,
            certificate: freeze.certificate,
            batches,
            proofs,
            ballot_proofs: ballot_proofs.then_some(all_proofs),
            dummies: rolls.dummies,
            flag_keys,
            zero_packages,
            selection,
        },
    })
}

/// The key set against `trusted`, the log chain to the manifest head and its batch count, and
/// at most 2^16 logged packages: what the fetch may follow.
fn authenticate(data: &ElectionData, trusted: &TrustedWardens) -> Result<(), VerifyError> {
    let vks = data
        .key_set
        .verify(trusted, None)
        .map_err(VerifyError::KeySet)?;
    if data.manifest.election_id != vks.params.election_id {
        return Err(VerifyError::WrongElection);
    }
    let head = verify_log(&vks.params, trusted, &vks.genesis, &data.log)?;
    if head != data.manifest.manifest_head {
        return Err(VerifyError::HeadMismatch { computed: head });
    }
    if u32::try_from(data.log.len()).ok() != Some(data.manifest.batch_count) {
        return Err(VerifyError::BatchCountMismatch {
            got: data.log.len(),
            expected: data.manifest.batch_count,
        });
    }
    let logged: u64 = data.log.iter().map(|e| u64::from(e.k)).sum();
    if logged > u64::from(wardens_protocol::params::MAX_SELECTION_ENTRIES) {
        return Err(VerifyError::TooManyEntries(logged));
    }
    Ok(())
}

/// Complaint proofs checked at once by [`fetch_verified_election_data`].
const COMPLAINT_WINDOW: usize = 8;

/// One valid complaint per excluded package: fetched (trying the next listing Ready if one
/// fails), checked against the served package bytes and the key set, dropped. The
/// verification re-derives everything else; this only stands in for holding the proofs.
async fn check_fetched_complaints(
    client: &HubClient,
    id: &ElectionId,
    data: &ElectionData,
    batches: &[Vec<Vec<u8>>],
    zero: &[ZeroPackage],
    req: &FreezeRequest,
    verifier: &dyn ComplaintVerifier,
) -> Result<BTreeSet<(u8, Digest, Digest)>, SdkError> {
    let params = &data.key_set.params;
    let mut bytes_of: HashMap<Digest, &[u8]> = HashMap::new();
    for b in batches
        .iter()
        .flatten()
        .chain(zero.iter().map(|z| &z.package))
    {
        bytes_of.insert(pkg_digest(b), b);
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
