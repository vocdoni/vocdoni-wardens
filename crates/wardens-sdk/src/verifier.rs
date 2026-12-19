//! Independent election verification, the verified tally and the voter check (SPEC.md
//! "Verification", "Voter check"), and offline certificate checking (SPEC.md "One election, step
//! by step"). Everything is checked against the caller's `TrustedWardens`; the hub or a mirror is
//! only a data source.
//!
//! A check runs in two passes. The first takes everything but the batches: the key set and the
//! organizer's signature, the log chain and every custody certificate, the exclusion set, a
//! verified election's freeze certificate, and every partial and abstain signature. The second
//! takes the batches in log order, each checked against its verified log entry as it arrives and
//! then dropped, keeping about 100 bytes per ballot. The commitment sums add every package outside
//! the exclusion set; the superseded ones are subtracted at the end from their batches read again,
//! and a verified election's excluded packages are read again for their complaints.
mod check;
mod light;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use wardens_protocol::batch::{CustodyCertificate, LogEntryInfo, verify_cert_in_log};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet};
use wardens_protocol::complaint::{ComplaintVerifier, ReadyEntry};
use wardens_protocol::error::TallyError;
use wardens_protocol::freeze::{FreezeCertificate, FreezeRequest};
use wardens_protocol::package::{BallotEnvelope, Package, parse_full_package};
use wardens_protocol::parallel;
use wardens_protocol::params::{CensusEntry, ElectionParams, TrustedWardens};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{Consistency, FinalManifest, LoggedPackage};
use wardens_protocol::validator::{BallotValidator, MAX_PROOF_THREADS};
use wardens_protocol::wire::{ErrorCode, ExclusionsResponse, ResultResponse};
use wardens_protocol::{Digest, ElectionId, VoterId};

pub(crate) use check::check_key_set;
use check::{
    Served, Stream, TallyCheck, check_batch, check_chain, check_log, check_mode, election_matrix,
    unproven,
};
pub use light::{
    LightEvidence, LightReceipt, fetch_light_evidence, verify_ballot_counted_light,
    verify_ballot_counted_light_data,
};

use crate::client::HubClient;
use crate::error::{NotCounted, ReceiptError, SdkError, VerifyError};
use crate::rt::{self, cpu};

/// An election's data as served, for offline verification.
#[derive(Clone, Debug)]
pub struct ElectionData {
    pub key_set: ElectionKeySet,
    /// The organizer's create signature over `key_set.params`, as in `ElectionInfo`.
    pub organizer_sig: Vec<u8>,
    /// Empty in CSP mode, which has no census.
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

/// The verified log a check leaves for the receipt answers.
struct CountedView {
    log: Vec<LoggedPackage>,
    excluded: BTreeSet<Digest>,
    /// `counted_set_digest` of the counted set, and its size.
    counted_digest: Digest,
    counted: u64,
}

/// Election `id`'s data, offline: key set, census, log chain with every batch's packages (each
/// eligible and logged once), exclusion set, partials with their aggregate openings and the
/// recomputed tally with its bound. Data of another election is refused, so a mirror cannot
/// substitute one. A verified election is refused here: see [`verify_verified_election_data`].
pub fn verify_election_data(
    data: &ElectionData,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<VerifiedOutcome, VerifyError> {
    verify_data(data, id, trusted, None).map(|(o, _)| o)
}

/// [`verify_election_data`] of a verified election, which also checks the freeze and every
/// complaint. With a `validator`, every ballot proof is checked too, so ballot validity does not
/// rest on the wardens.
pub fn verify_verified_election_data(
    d: &VerifiedElectionData,
    id: &ElectionId,
    trusted: &TrustedWardens,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<VerifiedOutcome, VerifyError> {
    let held = Some((evidence(&d.evidence, complaints, validator), &d.evidence));
    verify_data(&d.data, id, trusted, held).map(|(o, _)| o)
}

/// "My ballot was counted": [`verify_verified_election_data`] with the params pinned to
/// `expected`, then `receipt` must be logged, the final package of its voter (highest
/// `LoggedPackage::rank`) and not excluded.
/// The positive answer rests on the freeze certificate, not on custody certificates;
/// `NotCounted(Excluded)` means a warden proved the package unopenable with a valid complaint.
pub fn verify_ballot_counted(
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
    d: &VerifiedElectionData,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<CountedReceipt, ReceiptError> {
    pin(&d.data.key_set.params, expected)?;
    let held = Some((evidence(&d.evidence, complaints, validator), &d.evidence));
    let (outcome, view) = verify_data(&d.data, &expected.election_id, trusted, held)?;
    receipt_answer(outcome, view, receipt)
}

/// [`verify_ballot_counted`] against the hub or a mirror, streaming as [`verify_election`]
/// does; the params are compared with `expected` before anything else is fetched. The outer
/// error is a failed fetch, the inner result the answer.
pub async fn verify_ballot_counted_online(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    expected: &ElectionParams,
    receipt: &Digest,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<Result<CountedReceipt, ReceiptError>, SdkError> {
    let tally = Some(Online {
        complaints,
        validator,
    });
    let pins = Pins {
        expected: Some(expected),
        ..Pins::default()
    };
    match verify_online(client, id, trusted, tally, pins, None).await {
        Ok(p) => Ok(receipt_answer(p.outcome, p.view, receipt)),
        Err(Stop::Verify(e)) => Ok(Err(e.into())),
        Err(Stop::Fetch(e)) => Err(e),
    }
}

/// The served params must be `expected`, of a verified election.
fn pin(served: &ElectionParams, expected: &ElectionParams) -> Result<(), VerifyError> {
    if served != expected {
        return Err(VerifyError::ParamsMismatch);
    }
    if !expected.verified() {
        return Err(VerifyError::NotVerifiedElection);
    }
    Ok(())
}

/// The receipt check once the election verified; its callers [`pin`] the params first, so the
/// election is a verified one.
fn receipt_answer(
    outcome: VerifiedOutcome,
    view: CountedView,
    receipt: &Digest,
) -> Result<CountedReceipt, ReceiptError> {
    if outcome.state != ElectionState::Finished {
        return Err(ReceiptError::NoTally(outcome.state));
    }
    let mine = view
        .log
        .iter()
        .rev()
        .find(|p| p.digest == *receipt)
        .ok_or(ReceiptError::NotFound)?;
    if view
        .log
        .iter()
        .any(|p| p.voter_id == mine.voter_id && p.rank() > mine.rank())
    {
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

fn evidence<'a>(
    ev: &'a TallyEvidence,
    complaints: &'a dyn ComplaintVerifier,
    validator: Option<&'a dyn BallotValidator>,
) -> TallyCheck<'a> {
    TallyCheck {
        request: ev.request.as_ref(),
        certificate: ev.certificate.as_ref(),
        complaints,
        validator,
    }
}

/// The two passes over data held in memory; a verified election's complaints come from
/// `evidence`, each excluded package's listings tried in Ready order.
fn verify_data(
    data: &ElectionData,
    id: &ElectionId,
    trusted: &TrustedWardens,
    tally: Option<(TallyCheck<'_>, &TallyEvidence)>,
) -> Result<(VerifiedOutcome, CountedView), VerifyError> {
    let (check, held) = tally.unzip();
    let vks = check_key_set(&data.key_set, &data.organizer_sig, trusted, id)?;
    check_mode(&vks.params, check.is_some())?;
    check_log(&vks, trusted, &data.manifest, &data.log)?;
    if data.batches.len() != data.log.len() {
        return Err(VerifyError::BatchCountMismatch {
            got: data.batches.len(),
            expected: data.manifest.batch_count,
        });
    }
    let mut s = Stream::begin(&vks, trusted, served(data), check)?;
    for envelopes in &data.batches {
        s.batch(envelopes)?;
    }
    for (n, needs) in s.settle()? {
        let envelopes = usize::try_from(n)
            .ok()
            .and_then(|i| data.batches.get(i))
            .ok_or(VerifyError::BatchDataMismatch(n))?;
        let prove = s.revisit(n, &needs, envelopes)?;
        if let Some(held) = held {
            prove_held(&mut s, prove, &held.complaints)?;
        }
    }
    s.finish()
}

fn served(data: &ElectionData) -> Served<'_> {
    Served {
        key_set: &data.key_set,
        census: &data.census,
        log: &data.log,
        manifest: &data.manifest,
        exclusions: &data.exclusions,
        result: &data.result,
    }
}

/// One valid held complaint for each of `prove`, checked in parallel; the error is the last
/// listing's of the first package (in log order) that none proves.
fn prove_held(
    s: &mut Stream<'_>,
    prove: Vec<(Digest, Package)>,
    held: &BTreeMap<(u8, Digest), Vec<u8>>,
) -> Result<(), VerifyError> {
    if prove.is_empty() {
        return Ok(());
    }
    {
        let cs = s.complaints().ok_or(VerifyError::NotVerifiedElection)?;
        let items: Vec<_> = prove
            .iter()
            .map(|(d, pkg)| (d, pkg, s.listings(d)))
            .collect();
        parallel::first_failure(&items, s.threads, |(d, pkg, listings)| {
            let mut last = unproven(**d);
            for (i, e) in listings {
                if let Some(proof) = held.get(&(*i, **d)) {
                    match cs.check(*i, e, pkg, proof) {
                        Ok(()) => return Ok(()),
                        Err(err) => last = err,
                    }
                }
            }
            Err(last)
        })
        .map_err(|(_, e)| VerifyError::Tally(e))?;
    }
    for (d, _) in prove {
        s.proven(d);
    }
    Ok(())
}

/// Fetches everything from the hub and checks it as [`verify_election_data`] does, verifying
/// before fetching: no batch is requested before the key set, the log and every signature that
/// does not need a batch have passed, and each batch is checked against its log entry as it
/// arrives. The CPU-heavy steps run under `block_in_place` on a multi-thread runtime; on a
/// current-thread runtime they block it, so run the check on a multi-thread one.
pub async fn verify_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<VerifiedOutcome, SdkError> {
    Ok(
        verify_online(client, id, trusted, None, Pins::default(), None)
            .await?
            .outcome,
    )
}

/// [`verify_election`] for a verified election, as [`verify_verified_election_data`] does: ballot
/// proofs too with a `validator`. Each excluded package's complaint proof is fetched once its
/// Ready lists are checked, checked with `complaints` and dropped, so no proof set is held.
pub async fn verify_verified_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<VerifiedOutcome, SdkError> {
    let tally = Some(Online {
        complaints,
        validator,
    });
    Ok(
        verify_online(client, id, trusted, tally, Pins::default(), None)
            .await?
            .outcome,
    )
}

/// What an online check of a verified election is checked with.
struct Online<'a> {
    complaints: &'a dyn ComplaintVerifier,
    validator: Option<&'a dyn BallotValidator>,
}

/// Why an online check stopped: a fetch that failed, or a verdict on what was served.
enum Stop {
    Fetch(SdkError),
    Verify(VerifyError),
}

impl From<SdkError> for Stop {
    fn from(e: SdkError) -> Self {
        Stop::Fetch(e)
    }
}

impl From<VerifyError> for Stop {
    fn from(e: VerifyError) -> Self {
        Stop::Verify(e)
    }
}

impl From<Stop> for SdkError {
    fn from(s: Stop) -> Self {
        match s {
            Stop::Fetch(e) => e,
            Stop::Verify(e) => SdkError::Verify(e),
        }
    }
}

/// Where an online check is, reported after each batch it checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub phase: Phase,
    pub batches_done: u32,
    pub batches_total: u32,
    /// Ballot proofs checked so far; 0 without a validator.
    pub proofs_checked: u64,
}

/// Called after each batch. `Sync` natively, so a check's future stays `Send`; on wasm32 it
/// wraps a JS function.
#[cfg(not(target_arch = "wasm32"))]
pub type OnProgress<'a> = &'a (dyn Fn(Progress) + Sync);
#[cfg(target_arch = "wasm32")]
pub type OnProgress<'a> = &'a dyn Fn(Progress);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Every logged batch, in log order.
    Batches,
    /// The batches read again for superseded and excluded packages.
    Revisit,
}

/// What [`verify_election_with`] checks with. The default checks a stock election.
#[derive(Clone, Copy, Default)]
pub struct CheckOptions<'a> {
    /// Checks a verified election, its freeze and every complaint, with this verifier.
    pub complaints: Option<&'a dyn ComplaintVerifier>,
    /// With `complaints`: every ballot proof too.
    pub validator: Option<&'a dyn BallotValidator>,
    /// The served params must equal these, of a verified election, before anything else is
    /// fetched.
    pub expected: Option<&'a ElectionParams>,
    /// The served params must equal these, in any mode, before anything else is fetched: a
    /// receipt's params. A difference is `ParamsMismatch`.
    pub pinned: Option<&'a ElectionParams>,
    /// Answers what became of this package in the verified log.
    pub receipt: Option<Digest>,
    pub progress: Option<OnProgress<'a>>,
    /// Keeps the checked census's voter ids in [`CheckedElection::census`] (group partitions).
    pub keep_census: bool,
}

/// A receipt's fate in a check's verified log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiptStatus {
    /// `(batch_no, position)` when the log holds it.
    pub logged: Option<(u32, u32)>,
    pub voter_id: Option<VoterId>,
    /// No logged package of its voter ranks higher (`LoggedPackage::rank`).
    pub final_for_voter: bool,
    pub excluded: bool,
    /// Logged, final, not excluded and the election finished: the tally counts it.
    pub counted: bool,
}

/// What [`verify_election_with`] proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedElection {
    pub outcome: VerifiedOutcome,
    /// The params the trusted committee and the organizer signed.
    pub params: ElectionParams,
    pub manifest_head: Digest,
    pub receipt: Option<ReceiptStatus>,
    /// The last checked log head (the served head of an empty log).
    pub log_head: Digest,
    /// `counted_set_digest` of the counted set, and its size.
    pub counted_digest: Digest,
    pub counted: u64,
    /// Logged packages, revotes included, and the distinct voters behind them.
    pub logged: u64,
    pub voters: u64,
    /// Longest stretch of `[start, end]`, in seconds, with no logged package's `cast_at`.
    pub longest_gap: u64,
    /// The census's voter ids, with `CheckOptions::keep_census`.
    pub census: Option<Vec<VoterId>>,
}

/// The longest stretch of `[start, end]` without a `cast_at` among `log`.
fn longest_gap(log: &[LoggedPackage], start: u64, end: u64) -> u64 {
    let mut at: Vec<u64> = log.iter().map(|p| p.cast_at.clamp(start, end)).collect();
    at.sort_unstable();
    let mut prev = start;
    let mut gap = 0;
    for t in at.into_iter().chain([end]) {
        gap = gap.max(t.saturating_sub(prev));
        prev = t;
    }
    gap
}

/// [`verify_election`] or [`verify_verified_election`] as `opts` say, with progress and an
/// optional receipt. The outer error is a failed fetch (`SdkError::NotClosed` before the close),
/// the inner result the verdict on the served data.
pub async fn verify_election_with(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    opts: CheckOptions<'_>,
) -> Result<Result<CheckedElection, VerifyError>, SdkError> {
    let tally = opts.complaints.map(|complaints| Online {
        complaints,
        validator: opts.validator,
    });
    let pins = Pins {
        expected: opts.expected,
        pinned: opts.pinned,
        keep_census: opts.keep_census,
    };
    match verify_online(client, id, trusted, tally, pins, opts.progress).await {
        Ok(p) => {
            let receipt = (opts.receipt).map(|r| receipt_status(&p.view, &r, p.outcome.state));
            let voters: BTreeSet<&VoterId> = p.view.log.iter().map(|l| &l.voter_id).collect();
            let gap = longest_gap(&p.view.log, p.params.start, p.params.end);
            Ok(Ok(CheckedElection {
                log_head: p.log_head,
                counted_digest: p.view.counted_digest,
                counted: p.view.counted,
                logged: p.view.log.len() as u64,
                voters: voters.len() as u64,
                longest_gap: gap,
                census: p.census,
                outcome: p.outcome,
                params: p.params,
                manifest_head: p.manifest_head,
                receipt,
            }))
        }
        Err(Stop::Verify(e)) => Ok(Err(e)),
        Err(Stop::Fetch(e)) => Err(e),
    }
}

/// The served key set, checked against `trusted` and the organizer's signature, with no voter
/// policy on θ. The outer error is a failed fetch, the inner the verdict.
pub async fn fetch_key_set(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
) -> Result<Result<VerifiedKeySet, VerifyError>, SdkError> {
    let info = client.election(id).await?;
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    Ok(cpu(|| {
        check_key_set(&key_set, &info.organizer_sig, trusted, id)
    }))
}

fn receipt_status(view: &CountedView, receipt: &Digest, state: ElectionState) -> ReceiptStatus {
    let Some(mine) = view.log.iter().rev().find(|p| p.digest == *receipt) else {
        return ReceiptStatus {
            logged: None,
            voter_id: None,
            final_for_voter: false,
            excluded: false,
            counted: false,
        };
    };
    let final_for_voter = !view
        .log
        .iter()
        .any(|p| p.voter_id == mine.voter_id && p.rank() > mine.rank());
    let excluded = view.excluded.contains(receipt);
    ReceiptStatus {
        logged: Some((mine.batch_no, mine.position)),
        voter_id: Some(mine.voter_id),
        final_for_voter,
        excluded,
        counted: final_for_voter && !excluded && state == ElectionState::Finished,
    }
}

/// What an online check proved, with the verified log it leaves for receipt answers.
struct Proven {
    outcome: VerifiedOutcome,
    view: CountedView,
    params: ElectionParams,
    manifest_head: Digest,
    log_head: Digest,
    census: Option<Vec<VoterId>>,
}

/// The params an online check compares the served ones with, as [`CheckOptions`] names them.
#[derive(Clone, Copy, Default)]
struct Pins<'a> {
    expected: Option<&'a ElectionParams>,
    pinned: Option<&'a ElectionParams>,
    /// Keep the census's voter ids in [`Proven::census`].
    keep_census: bool,
}

/// The two passes against the hub. With pins, the served params must equal them before
/// anything else is fetched.
async fn verify_online(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    tally: Option<Online<'_>>,
    pins: Pins<'_>,
    progress: Option<OnProgress<'_>>,
) -> Result<Proven, Stop> {
    let info = client.election(id).await?;
    let key_set = info.key_set.ok_or(SdkError::KeySetNotReady)?;
    if pins.pinned.is_some_and(|p| *p != key_set.params) {
        return Err(VerifyError::ParamsMismatch.into());
    }
    if let Some(expected) = pins.expected {
        pin(&key_set.params, expected)?;
    }
    let vks = cpu(|| check_key_set(&key_set, &info.organizer_sig, trusted, id))?;
    let params = &vks.params;
    check_mode(params, tally.is_some())?;
    let manifest = client.manifest(id).await?.ok_or(SdkError::NotClosed)?;
    let log = client.log(id).await?.entries;
    cpu(|| check_log(&vks, trusted, &manifest, &log))?;
    // A CSP election has no census: its ballots carry their credentials.
    let census = match params.csp_key() {
        Some(_) => Vec::new(),
        None => client.census(id).await?,
    };
    let exclusions = client.exclusions(id).await?;
    let result = client.result(id).await?;
    let (request, certificate) = match tally {
        Some(_) => fetch_freeze(client, id, params.nu).await?,
        None => (None, None),
    };
    let check = tally.map(|t| TallyCheck {
        request: request.as_ref(),
        certificate: certificate.as_ref(),
        complaints: t.complaints,
        validator: t.validator,
    });
    let ballot_proofs = check.as_ref().is_some_and(|t| t.validator.is_some());
    let served = Served {
        key_set: &key_set,
        census: &census,
        log: &log,
        manifest: &manifest,
        exclusions: &exclusions,
        result: &result,
    };
    let mut s = cpu(|| Stream::begin(&vks, trusted, served, check))?;
    let numbers = log.iter().map(|e| e.batch_no).collect();
    let mut batches = Prefetch::new(client, id, ballot_proofs, numbers);
    let mut done = Progress {
        phase: Phase::Batches,
        batches_done: 0,
        batches_total: u32::try_from(log.len()).unwrap_or(u32::MAX),
        proofs_checked: 0,
    };
    while let Some(envelopes) = batches.next().await? {
        cpu(|| s.batch(&envelopes))?;
        done.batches_done += 1;
        if ballot_proofs {
            done.proofs_checked += envelopes.len() as u64;
        }
        if let Some(f) = progress {
            f(done);
        }
    }
    let plan = cpu(|| s.settle())?;
    let numbers = plan.iter().map(|(n, _)| *n).collect();
    let mut again = Prefetch::new(client, id, false, numbers);
    done.phase = Phase::Revisit;
    done.batches_done = 0;
    done.batches_total = u32::try_from(plan.len()).unwrap_or(u32::MAX);
    for (n, needs) in &plan {
        let envelopes = again
            .next()
            .await?
            .ok_or(SdkError::InvalidInput("a planned batch was not fetched"))?;
        let prove = cpu(|| s.revisit(*n, needs, &envelopes))?;
        drop(envelopes);
        prove_online(client, id, &mut s, prove).await?;
        done.batches_done += 1;
        if let Some(f) = progress {
            f(done);
        }
    }
    let (outcome, view) = cpu(|| s.finish())?;
    // An empty log's head is the checked genesis, the final manifest's head (gate G7).
    let log_head = log.last().map_or(manifest.manifest_head, |e| e.log_head);
    Ok(Proven {
        outcome,
        view,
        params: vks.params.clone(),
        manifest_head: manifest.manifest_head,
        log_head,
        census: pins
            .keep_census
            .then(|| census.iter().map(|e| e.voter_id).collect()),
    })
}

/// Complaint proofs fetched and checked at once.
const COMPLAINT_WINDOW: usize = 8;

/// An excluded package and the Ready listings left to try for it.
type Pending = (Digest, Package, Vec<(u8, ReadyEntry)>);

/// One valid complaint for each of `prove`: fetched (the next listing Ready if one fails),
/// checked and dropped.
async fn prove_online(
    client: &HubClient,
    id: &ElectionId,
    s: &mut Stream<'_>,
    prove: Vec<(Digest, Package)>,
) -> Result<(), Stop> {
    let mut pending: Vec<Pending> = prove
        .into_iter()
        .map(|(d, pkg)| {
            let listings = s.listings(&d);
            (d, pkg, listings)
        })
        .collect();
    let mut proven = Vec::new();
    while !pending.is_empty() {
        let take = pending.len().min(COMPLAINT_WINDOW);
        let window: Vec<_> = pending.drain(..take).collect();
        let fetched = futures_util::future::join_all(window.iter().map(|(d, _, l)| async move {
            match l.first() {
                Some((i, _)) => served_proof(client.complaint(id, *i, d).await),
                None => Ok(None),
            }
        }))
        .await
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?;
        let results = {
            let cs = s.complaints().ok_or(VerifyError::NotVerifiedElection)?;
            let items: Vec<_> = window.iter().zip(&fetched).collect();
            cpu(|| {
                parallel::map(&items, s.threads, |((d, pkg, l), proof)| {
                    let (Some((i, e)), Some(proof)) = (l.first(), proof) else {
                        return Err(unproven(*d));
                    };
                    cs.check(*i, e, pkg, proof)
                })
            })
        };
        for ((d, pkg, mut l), r) in window.into_iter().zip(results) {
            match r {
                Ok(()) => proven.push(d),
                Err(_) if l.len() > 1 => {
                    l.remove(0);
                    pending.push((d, pkg, l));
                }
                Err(e) => return Err(VerifyError::Tally(e).into()),
            }
        }
    }
    for d in proven {
        s.proven(d);
    }
    Ok(())
}

/// A complaint fetch's proof; `None` when the hub answered without a usable one (not found,
/// malformed, another complaint, too large), so the next listing may hold it. Any other failure
/// is a failed fetch, not a verdict on the election.
fn served_proof(r: Result<Vec<u8>, SdkError>) -> Result<Option<Vec<u8>>, SdkError> {
    match r {
        Ok(proof) => Ok(Some(proof)),
        Err(SdkError::Api(e)) if e.code == ErrorCode::NotFound => Ok(None),
        Err(
            SdkError::Decode(_) | SdkError::InvalidInput(_) | SdkError::ResponseTooLarge { .. },
        ) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Batches fetched ahead of their check, in order, at most this many in flight. On wasm32 one:
/// the browser's memory, not the round trips, bounds a check there.
#[cfg(not(target_arch = "wasm32"))]
const FETCH_WINDOW: usize = 4;
#[cfg(target_arch = "wasm32")]
const FETCH_WINDOW: usize = 1;

/// Batch fetches run by spawned tasks, so they go on while the caller checks a batch; dropping
/// it aborts the rest.
struct Prefetch {
    client: HubClient,
    id: ElectionId,
    ballot_proofs: bool,
    todo: std::vec::IntoIter<u32>,
    inflight: VecDeque<rt::Task<Result<Vec<BallotEnvelope>, SdkError>>>,
}

impl Prefetch {
    fn new(client: &HubClient, id: &ElectionId, ballot_proofs: bool, numbers: Vec<u32>) -> Self {
        let mut p = Prefetch {
            client: client.clone(),
            id: *id,
            ballot_proofs,
            todo: numbers.into_iter(),
            inflight: VecDeque::new(),
        };
        p.fill();
        p
    }

    fn fill(&mut self) {
        while self.inflight.len() < FETCH_WINDOW {
            let Some(n) = self.todo.next() else { return };
            let (client, id, proofs) = (self.client.clone(), self.id, self.ballot_proofs);
            self.inflight.push_back(rt::spawn(async move {
                if proofs {
                    client.batch(&id, n).await.map(|r| r.envelopes)
                } else {
                    client.batch_packages(&id, n).await.map(|r| r.envelopes)
                }
            }));
        }
    }

    /// The next batch's envelopes, `None` past the last.
    async fn next(&mut self) -> Result<Option<Vec<BallotEnvelope>>, SdkError> {
        let Some(mut task) = self.inflight.pop_front() else {
            return Ok(None);
        };
        let envelopes = task.join().await??;
        self.fill();
        Ok(Some(envelopes))
    }
}

/// `GET /freeze` and the Ready messages it names, at most ν distinct indices.
async fn fetch_freeze(
    client: &HubClient,
    id: &ElectionId,
    nu: u8,
) -> Result<(Option<FreezeRequest>, Option<FreezeCertificate>), SdkError> {
    let freeze = client.freeze(id).await?;
    let request = match freeze.summary {
        Some(summary) => {
            let ix = &summary.ready_indices;
            if ix.len() > usize::from(nu) {
                return Err(SdkError::InvalidInput(
                    "hub listed more Ready messages than wardens",
                ));
            }
            if ix.iter().collect::<BTreeSet<_>>().len() != ix.len() {
                return Err(SdkError::InvalidInput("hub listed a Ready index twice"));
            }
            let readys =
                futures_util::future::try_join_all(ix.iter().map(|&i| client.ready(id, i))).await?;
            Some(summary.with_readys(readys).ok_or(SdkError::InvalidInput(
                "hub served Ready messages of other indices",
            ))?)
        }
        None => None,
    };
    Ok((request, freeze.certificate))
}

/// Offline data for [`verify_verified_election_data`] and [`verify_ballot_counted`], holding one
/// complaint proof per listing of each excluded package (the `_online` checks stream them).
/// `ballot_proofs` also fetches every ballot proof; nothing here is trusted before verification.
pub async fn fetch_verified_election_data(
    client: &HubClient,
    id: &ElectionId,
    ballot_proofs: bool,
) -> Result<VerifiedElectionData, SdkError> {
    let data = fetch_data(client, id, ballot_proofs).await?;
    let (request, certificate) = fetch_freeze(client, id, data.key_set.params.nu).await?;
    let mut complaints = BTreeMap::new();
    if let Some(req) = &request {
        for digest in &req.set.excluded {
            for r in req.readys.iter().filter(|r| r.entry(digest).is_some()) {
                // A listing the hub has no proof for is skipped; another may prove the exclusion.
                if let Some(proof) = served_proof(client.complaint(id, r.index, digest).await)? {
                    complaints.insert((r.index, *digest), proof);
                }
            }
        }
    }
    Ok(VerifiedElectionData {
        data,
        evidence: TallyEvidence {
            request,
            complaints,
            certificate,
        },
    })
}

/// Checks the complaint that rejected a submitted package (`PackageStatus::Rejected`): `index`
/// proved that its share of `package` (the full form the voter submitted) does not open, against
/// its key in the verified key set.
pub fn verify_rejection(
    keys: &VerifiedKeySet,
    package: &[u8],
    index: u8,
    proof: &[u8],
    verifier: &dyn ComplaintVerifier,
) -> Result<(), VerifyError> {
    let params = &keys.params;
    let pkg = parse_full_package(params, package)
        .map_err(|_| VerifyError::MalformedPackage {
            batch_no: 0,
            position: 0,
        })?
        .package;
    let matrix = election_matrix(params)?;
    let ek = usize::from(index)
        .checked_sub(1)
        .and_then(|k| keys.eks.get(k))
        .ok_or(TallyError::BadIndex(index))?;
    wardens_protocol::complaint::verify_complaint(
        Some(verifier),
        params,
        &matrix,
        index,
        &ek.to_bytes(),
        &pkg,
        proof,
    )
    .map_err(|e| {
        VerifyError::Tally(TallyError::BadComplaint {
            index,
            digest: pkg.digest(),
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

/// [`fetch_election_data`], every batch with its ballot proofs when `ballot_proofs`. The log's
/// chain and each batch's `D_b` are checked first, so a broken log costs no batch download.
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
    let manifest = client.manifest(id).await?.ok_or(SdkError::NotClosed)?;
    let log = client.log(id).await?.entries;
    check_chain(&key_set, &manifest, &log)?;
    let threads = parallel::threads(MAX_PROOF_THREADS);
    let numbers = log.iter().map(|e| e.batch_no).collect();
    let mut fetch = Prefetch::new(client, id, ballot_proofs, numbers);
    let mut batches = Vec::with_capacity(log.len());
    for entry in &log {
        let envelopes = fetch
            .next()
            .await?
            .ok_or(SdkError::InvalidInput("a logged batch was not fetched"))?;
        cpu(|| check_batch(&key_set.params, entry, &envelopes, threads))?;
        batches.push(envelopes);
    }
    // A CSP election has no census: its ballots carry their credentials.
    let census = match key_set.params.csp_key() {
        Some(_) => Vec::new(),
        None => client.census(id).await?,
    };
    Ok(ElectionData {
        key_set,
        organizer_sig: info.organizer_sig,
        census,
        log,
        batches,
        manifest,
        exclusions: client.exclusions(id).await?,
        result: client.result(id).await?,
    })
}

/// A custody certificate offline: validate `params` against `trusted`, recompute `D_b` from
/// `packages`, check the quorum of distinct valid acks, and check that `log` holds an entry with
/// the certificate's position, `prev_head`, `D_b` and `K`. The params come from the caller, so
/// they are validated first: an ack carries no index in its signed body, and a committee that
/// lists one warden twice, or a quorum of 0, would let one signature (or none) pass as a quorum.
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
