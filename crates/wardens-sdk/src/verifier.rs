//! Independent election verification, the verified tally and the voter check (SPEC.md
//! "Verification", "Voter check"), and offline certificate checking (SPEC.md "One election, step
//! by step"). Everything is checked against the caller's `TrustedWardens`; the hub or a mirror is
//! only a data source.
//!
//! A check runs in two passes. The first takes everything but the batches: the key set and the
//! organizer's signature, the log chain and every custody certificate, the exclusion set, the
//! freeze certificate, and every partial and abstain signature. The second takes the batches
//! newest first, each checked against its verified log entry as it arrives and then dropped,
//! keeping about 150 bytes per ballot. The commitment sums add each voter's highest-ranked
//! package met so far, unless excluded; excluded packages are kept, up to a bound, for their
//! complaints. Batches are read again only to subtract one added but not counted (a log out of
//! rank order) and for the excluded packages past the bound. With a validator,
//! the counted packages' bodies come last: each proof is checked, and the bodies' addresses
//! against the freeze's `proofs_root` (SPEC.md "Verification").
mod check;
#[cfg(test)]
mod differential;
mod light;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use wardens_protocol::batch::{CustodyCertificate, LogEntryInfo, verify_cert_in_log};
use wardens_protocol::body::{body_bytes, body_hash, max_body_len, open_body};
use wardens_protocol::ceremony::{ElectionKeySet, VerifiedKeySet};
use wardens_protocol::complaint::{ComplaintError, ComplaintVerifier, ReadyEntry};
use wardens_protocol::error::{CustodyError, TallyError};
use wardens_protocol::freeze::{FreezeCertificate, FreezeRequest};
use wardens_protocol::package::{BallotEnvelope, Package, parse_full_package, pkg_digest};
use wardens_protocol::parallel;
use wardens_protocol::params::{CensusEntry, ElectionParams, TrustedWardens};
use wardens_protocol::proofs::verify_path;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{Consistency, FinalManifest, LoggedPackage};
use wardens_protocol::validator::{BallotValidator, MAX_PROOF_THREADS};
use wardens_protocol::wire::{ErrorCode, ExclusionsResponse, FreezeSummary, ResultResponse};
use wardens_protocol::{Digest, ElectionId, VoterId};

pub(crate) use check::check_key_set;
use check::{
    CountedBody, KEEP_EXCLUDED, LogLine, Served, Stream, TallyCheck, check_batch, check_chain,
    check_log, check_log_end, check_log_part, election_matrix, held_body_hash, proofs_root_of,
    unproven,
};
pub use light::{
    LightEvidence, LightReceipt, fetch_light_evidence, verify_ballot_counted_light,
    verify_ballot_counted_light_data,
};

use crate::client::{BodyPart, HubClient, LogPages};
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
    /// ballot proofs from the bodies the hub still holds when fetched for an audit.
    pub batches: Vec<Vec<BallotEnvelope>>,
    pub manifest: FinalManifest,
    pub exclusions: ExclusionsResponse,
    pub result: ResultResponse,
}

/// The freeze evidence that completes [`ElectionData`].
#[derive(Clone, Debug)]
pub struct TallyEvidence {
    /// The freeze request: the Ready messages whose lists make the exclusion set. Its
    /// `proofs_root` is not read when the certificate has none (a freeze from before protocol 14).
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
    /// The freeze certificate binds the counted bodies (`proofs_root`); `false` for an election
    /// frozen before protocol 14, whose bodies are read by the addresses the hub lists.
    pub bodies_bound_by_freeze: bool,
}

/// The verified log a check leaves for the receipt answers.
struct CountedView {
    log: Vec<LoggedPackage>,
    excluded: BTreeSet<Digest>,
    /// `counted_set_digest` of the counted set, and its size.
    counted_digest: Digest,
    counted: u64,
}

/// Election `id`'s data checked offline as the module says; data of another election is refused,
/// so a mirror cannot substitute one. With a `validator` every ballot proof is checked too, so
/// ballot validity does not rest on the wardens; `None` leaves the proofs unchecked.
pub fn verify_verified_election_data(
    d: &VerifiedElectionData,
    id: &ElectionId,
    trusted: &TrustedWardens,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<VerifiedOutcome, VerifyError> {
    let check = evidence(&d.evidence, complaints, validator);
    verify_data(&d.data, id, trusted, check, &d.evidence).map(|(o, _)| o)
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
    let check = evidence(&d.evidence, complaints, validator);
    let (outcome, view) = verify_data(&d.data, &expected.election_id, trusted, check, &d.evidence)?;
    receipt_answer(outcome, view, receipt)
}

/// [`verify_ballot_counted`] against the hub or a mirror, streaming as
/// [`verify_verified_election`] does; the params are compared with `expected` before anything else is fetched. The outer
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
    let tally = Online {
        complaints,
        validator,
        keep: KEEP_EXCLUDED,
    };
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

/// The served params must be `expected`.
fn pin(served: &ElectionParams, expected: &ElectionParams) -> Result<(), VerifyError> {
    if served != expected {
        return Err(VerifyError::ParamsMismatch);
    }
    Ok(())
}

/// The receipt check once the election verified; its callers [`pin`] the params first.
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
        keep: KEEP_EXCLUDED,
    }
}

/// The two passes over data held in memory; the complaints come from `held`, each excluded
/// package's listings tried in Ready order.
fn verify_data(
    data: &ElectionData,
    id: &ElectionId,
    trusted: &TrustedWardens,
    check: TallyCheck<'_>,
    held: &TallyEvidence,
) -> Result<(VerifiedOutcome, CountedView), VerifyError> {
    let vks = check_key_set(&data.key_set, &data.organizer_sig, trusted, id)?;
    check_log(&vks, trusted, &data.manifest, &data.log)?;
    if data.batches.len() != data.log.len() {
        return Err(VerifyError::BatchCountMismatch {
            got: data.batches.len(),
            expected: data.manifest.batch_count,
        });
    }
    let lines: Vec<LogLine> = data.log.iter().map(LogLine::from).collect();
    let mut s = Stream::begin(&vks, trusted, served(data, &lines), check)?;
    for envelopes in data.batches.iter().rev() {
        s.batch(envelopes, None)?;
    }
    let plan = s.settle()?;
    let kept = s.take_kept();
    prove_held(&mut s, kept, &held.complaints)?;
    for (n, needs) in plan {
        let envelopes = usize::try_from(n)
            .ok()
            .and_then(|i| data.batches.get(i))
            .ok_or(VerifyError::BatchDataMismatch(n))?;
        let prove = s.revisit(n, &needs, envelopes)?;
        prove_held(&mut s, prove, &held.complaints)?;
    }
    let missing = check_held_bodies(&s, data)?;
    let done = s.finish()?;
    match missing {
        Some(digest) => Err(VerifyError::BodyMissing { digest }),
        None => Ok(done),
    }
}

/// Offline, with a validator: each counted package's proof from its held envelope, then
/// `proofs_root` over the bodies they make. Returns the first counted package held without one.
fn check_held_bodies(s: &Stream<'_>, data: &ElectionData) -> Result<Option<Digest>, VerifyError> {
    let Some(v) = s.validator() else {
        return Ok(None);
    };
    let bodies = s.counted_bodies();
    let held = bodies
        .iter()
        .map(|b| {
            let env = usize::try_from(b.batch_no)
                .ok()
                .and_then(|n| data.batches.get(n)?.get(usize::try_from(b.position).ok()?));
            env.map(|e| (b, e))
                .ok_or(VerifyError::BatchDataMismatch(b.batch_no))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let hashes = parallel::map(&held, s.threads, |(b, env)| match env.validity_proof {
        None => Ok(None),
        Some(_) => {
            s.check_body(v, b, env)?;
            held_body_hash(env).map(Some).ok_or(VerifyError::BadBody {
                digest: b.digest,
                reason: "does not encode".into(),
            })
        }
    })
    .into_iter()
    .collect::<Result<Vec<_>, _>>()?;
    if let Some((b, _)) = bodies.iter().zip(&hashes).find(|(_, h)| h.is_none()) {
        return Ok(Some(b.digest));
    }
    if let Some(root) = s.proofs_root() {
        let pairs = (bodies.iter().zip(hashes)).filter_map(|(b, h)| Some((b.digest, h?)));
        if proofs_root_of(pairs) != root {
            return Err(TallyError::ProofsRootMismatch.into());
        }
    }
    Ok(None)
}

fn served<'a>(data: &'a ElectionData, log: &'a [LogLine]) -> Served<'a> {
    Served {
        key_set: &data.key_set,
        census: &data.census,
        log,
        manifest: &data.manifest,
        exclusions: &data.exclusions,
        result: &data.result,
    }
}

/// One valid held complaint for each of `prove`, checked in parallel; the error is the last
/// listing's of the first package (in log order) that none proves while every listing holds its
/// signed blob. One with a listing not held as signed is `unserved`.
fn prove_held(
    s: &mut Stream<'_>,
    prove: Vec<(Digest, Package)>,
    held: &BTreeMap<(u8, Digest), Vec<u8>>,
) -> Result<(), VerifyError> {
    if prove.is_empty() {
        return Ok(());
    }
    let proven = {
        let cs = s.complaints();
        let items: Vec<_> = prove
            .iter()
            .map(|(d, pkg)| (d, pkg, s.listings(d)))
            .collect();
        let outcomes = parallel::map(&items, s.threads, |(d, pkg, listings)| {
            let (mut last, mut unserved) = (unproven(**d), false);
            for (i, e) in listings {
                match held
                    .get(&(*i, **d))
                    .and_then(|p| cs.check_served(*i, e, pkg, p))
                {
                    Some(Ok(())) => return Ok(true),
                    Some(Err(err)) => last = err,
                    None => unserved = true,
                }
            }
            if unserved { Ok(false) } else { Err(last) }
        });
        outcomes
            .into_iter()
            .collect::<Result<Vec<bool>, _>>()
            .map_err(VerifyError::Tally)?
    };
    for ((d, _), p) in prove.into_iter().zip(proven) {
        if p { s.proven(d) } else { s.unserved(d) }
    }
    Ok(())
}

/// [`verify_verified_election_data`] against the hub, checking before fetching (no batch before
/// the first pass, each complaint proof fetched, checked and dropped). The CPU-heavy steps use
/// `block_in_place`, so run it on a multi-thread runtime.
pub async fn verify_verified_election(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    complaints: &dyn ComplaintVerifier,
    validator: Option<&dyn BallotValidator>,
) -> Result<VerifiedOutcome, SdkError> {
    let tally = Online {
        complaints,
        validator,
        keep: KEEP_EXCLUDED,
    };
    Ok(
        verify_online(client, id, trusted, tally, Pins::default(), None)
            .await?
            .outcome,
    )
}

/// What an online check is checked with.
struct Online<'a> {
    complaints: &'a dyn ComplaintVerifier,
    validator: Option<&'a dyn BallotValidator>,
    /// Bytes of excluded packages kept from the pass (`TallyCheck::keep`).
    keep: usize,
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
    /// Batches, or in [`Phase::Proofs`] counted bodies.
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
    /// Every logged batch, newest first.
    Batches,
    /// The batches read again for excluded packages and for corrections of a log out of rank
    /// order.
    Revisit,
    /// The counted packages' bodies, with a validator.
    Proofs,
}

/// What [`verify_election_with`] checks with: [`CheckOptions::new`] and the fields to set.
#[derive(Clone, Copy)]
pub struct CheckOptions<'a> {
    /// Checks every complaint behind the exclusion set.
    pub complaints: &'a dyn ComplaintVerifier,
    /// Every ballot proof too; `None` leaves them unchecked, which a report must say.
    pub validator: Option<&'a dyn BallotValidator>,
    /// The served params must equal these before anything else is fetched.
    pub expected: Option<&'a ElectionParams>,
    /// The served params must equal these before anything else is fetched: a receipt's params.
    /// A difference is `ParamsMismatch`.
    pub pinned: Option<&'a ElectionParams>,
    /// Answers what became of this package in the verified log.
    pub receipt: Option<Digest>,
    pub progress: Option<OnProgress<'a>>,
    /// Keeps the checked census's voter ids in [`CheckedElection::census`] (group partitions).
    pub keep_census: bool,
}

impl<'a> CheckOptions<'a> {
    /// A check of the election and its complaints, ballot proofs unchecked until `validator`
    /// is set.
    pub fn new(complaints: &'a dyn ComplaintVerifier) -> Self {
        CheckOptions {
            complaints,
            validator: None,
            expected: None,
            pinned: None,
            receipt: None,
            progress: None,
            keep_census: false,
        }
    }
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

/// [`verify_verified_election`] as `opts` say, with progress and an optional receipt. The outer error is a failed fetch (`SdkError::NotClosed` before the close),
/// the inner result the verdict on the served data.
pub async fn verify_election_with(
    client: &HubClient,
    id: &ElectionId,
    trusted: &TrustedWardens,
    opts: CheckOptions<'_>,
) -> Result<Result<CheckedElection, VerifyError>, SdkError> {
    let tally = Online {
        complaints: opts.complaints,
        validator: opts.validator,
        keep: KEEP_EXCLUDED,
    };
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
    tally: Online<'_>,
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
    let manifest = client.manifest(id).await?.ok_or(SdkError::NotClosed)?;
    let log = stream_log(client, id, &vks, trusted, &manifest).await?;
    // A CSP election has no census: its ballots carry their credentials.
    let census = match params.csp_key() {
        Some(_) => Vec::new(),
        None => client.census(id).await?,
    };
    let exclusions = client.exclusions(id).await?;
    let result = client.result(id).await?;
    let (request, certificate) = fetch_freeze(client, id, params.nu).await?;
    let check = TallyCheck {
        request: request.as_ref(),
        certificate: certificate.as_ref(),
        complaints: tally.complaints,
        validator: tally.validator,
        keep: tally.keep,
    };
    let ballot_proofs = check.validator.is_some();
    let max_body = max_body_len(params);
    let served = Served {
        key_set: &key_set,
        census: &census,
        log: &log,
        manifest: &manifest,
        exclusions: &exclusions,
        result: &result,
    };
    let mut s = cpu(|| Stream::begin(&vks, trusted, served, check))?;
    let numbers = log.iter().rev().map(|e| e.batch_no).collect();
    let mut batches = Prefetch::new(client, id, ballot_proofs, numbers);
    let mut done = Progress {
        phase: Phase::Batches,
        batches_done: 0,
        batches_total: u32::try_from(log.len()).unwrap_or(u32::MAX),
        proofs_checked: 0,
    };
    let mut proofs = s.validator().map(|v| InPass::new(client, id, max_body, v));
    while let Some((envelopes, listed)) = batches.next().await? {
        let added = cpu(|| s.batch(&envelopes, Some(&listed)))?;
        if let Some(p) = proofs.as_mut() {
            p.add(&s, added, &envelopes).await?;
            done.proofs_checked = p.checked;
        }
        done.batches_done += 1;
        if let Some(f) = progress {
            f(done);
        }
    }
    let read = match proofs {
        Some(p) => {
            let (read, checked) = p.finish(&s).await?;
            done.proofs_checked = checked;
            read
        }
        None => Vec::new(),
    };
    let plan = cpu(|| s.settle())?;
    // By log index; a Vec, not a map, keeps the wasm small.
    let mut by_log: Vec<Option<Read>> = Vec::new();
    for (arrival, r) in read {
        let Some(i) = s.log_index(arrival) else {
            continue;
        };
        if by_log.len() <= i {
            by_log.resize_with(i + 1, || None);
        }
        if let Some(slot) = by_log.get_mut(i) {
            *slot = Some(r);
        }
    }
    let kept = s.take_kept();
    prove_online(client, id, &mut s, kept).await?;
    let numbers = plan.iter().map(|(n, _)| *n).collect();
    let mut again = Prefetch::new(client, id, false, numbers);
    done.phase = Phase::Revisit;
    done.batches_done = 0;
    done.batches_total = u32::try_from(plan.len()).unwrap_or(u32::MAX);
    for (n, needs) in &plan {
        let (envelopes, _) = again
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
    let missing = match s.validator() {
        Some(v) => {
            let mut bodies = Bodies {
                client,
                id,
                max: max_body,
                progress,
                done,
            };
            bodies.check(&s, v, by_log).await?
        }
        None => None,
    };
    let (outcome, view) = cpu(|| s.finish())?;
    // A refutation found anywhere above is the answer before a missing body is.
    if let Some(digest) = missing {
        return Err(VerifyError::BodyMissing { digest }.into());
    }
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

/// [`check_log`] on the log read page by page ([`LogPages`]): the same chain from genesis, the
/// same certificates in the same order, each page chained from the head the previous one
/// ended at. Keeps only each entry's [`LogLine`].
async fn stream_log(
    client: &HubClient,
    id: &ElectionId,
    vks: &VerifiedKeySet,
    trusted: &TrustedWardens,
    manifest: &FinalManifest,
) -> Result<Vec<LogLine>, Stop> {
    if manifest.election_id != vks.params.election_id {
        return Err(VerifyError::WrongElection.into());
    }
    let mut pages = LogPages::new(client, *id, Some(manifest.batch_count));
    let mut head = vks.genesis;
    let mut lines: Vec<LogLine> = Vec::new();
    while let Some(page) = pages.next().await.map_err(verdict)? {
        let first = u32::try_from(lines.len()).map_err(|_| CustodyError::LogPosition(u32::MAX));
        let first = first.map_err(VerifyError::Custody)?;
        head = cpu(|| check_log_part(vks, trusted, first, &head, &page))?;
        lines.extend(page.iter().map(LogLine::from));
    }
    check_log_end(manifest, &head, lines.len())?;
    Ok(lines)
}

/// A fetch error that is a verdict on what was served (a page out of place) as one.
fn verdict(e: SdkError) -> Stop {
    match e {
        SdkError::Verify(v) => Stop::Verify(v),
        e => Stop::Fetch(e),
    }
}

/// Complaint proofs fetched and checked at once.
const COMPLAINT_WINDOW: usize = 8;

/// An excluded package, the Ready listings left to try for it, and whether a listing tried did
/// not serve its signed blob.
type Pending = (Digest, Package, Vec<(u8, ReadyEntry)>, bool);

/// One valid complaint for each of `prove`: fetched (the next listing Ready if one fails),
/// checked and dropped. A package one of whose listings serves no signed blob is `unserved`
/// unless another proves it; only one whose every listing fails its check is refuted.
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
            (d, pkg, listings, false)
        })
        .collect();
    let (mut proven, mut missing) = (Vec::new(), Vec::new());
    while !pending.is_empty() {
        let take = pending.len().min(COMPLAINT_WINDOW);
        let window: Vec<_> = pending.drain(..take).collect();
        let fetched =
            futures_util::future::join_all(window.iter().map(|(d, _, l, _)| async move {
                match l.first() {
                    Some((i, _)) => served_proof(client.complaint(id, *i, d).await),
                    None => Ok(None),
                }
            }))
            .await
            .into_iter()
            .collect::<Result<Vec<_>, _>>()?;
        let results = {
            let cs = s.complaints();
            let items: Vec<_> = window.iter().zip(&fetched).collect();
            cpu(|| {
                parallel::map(&items, s.threads, |((d, pkg, l, _), proof)| {
                    let Some((i, e)) = l.first() else {
                        return Some(Err(unproven(*d)));
                    };
                    cs.check_served(*i, e, pkg, proof.as_deref()?)
                })
            })
        };
        for ((d, pkg, mut l, unserved), r) in window.into_iter().zip(results) {
            match r {
                Some(Ok(())) => proven.push(d),
                r if l.len() > 1 => {
                    l.remove(0);
                    pending.push((d, pkg, l, unserved || r.is_none()));
                }
                None => missing.push(d),
                Some(Err(_)) if unserved => missing.push(d),
                Some(Err(e)) => return Err(VerifyError::Tally(e).into()),
            }
        }
    }
    for d in proven {
        s.proven(d);
    }
    for d in missing {
        s.unserved(d);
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
    inflight: VecDeque<rt::Task<Result<BatchRead, SdkError>>>,
}

/// A batch's envelopes and the body address the hub lists for each.
type BatchRead = (Vec<BallotEnvelope>, Vec<Digest>);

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
                    client
                        .batch(&id, n)
                        .await
                        .map(|r| (r.envelopes, r.body_hashes))
                } else {
                    (client.batch_packages(&id, n).await).map(|r| (r.envelopes, r.body_hashes))
                }
            }));
        }
    }

    /// The next batch, `None` past the last.
    async fn next(&mut self) -> Result<Option<BatchRead>, SdkError> {
        let Some(mut task) = self.inflight.pop_front() else {
            return Ok(None);
        };
        let envelopes = task.join().await??;
        self.fill();
        Ok(Some(envelopes))
    }
}

/// Bodies fetched at once: the hub's default public seats (`--body-reads`); on wasm32 fewer, as
/// each may hold a proof of up to 4 MiB.
#[cfg(not(target_arch = "wasm32"))]
const BODY_WINDOW: usize = 8;
#[cfg(target_arch = "wasm32")]
const BODY_WINDOW: usize = 4;

/// A counted package's body as the batch pass read it.
#[derive(Debug)]
enum Read {
    Checked,
    /// Not served (404 or 410).
    Missing,
    Refuted(VerifyError),
}

/// `env`'s body by its address, rebuilt from the envelope and the proof read past it. One that
/// misses `listed` (another valid signature) or whose ranged read fails in transport (a denied
/// CORS preflight) is read whole, never a verdict; `false` if the range was not answered.
async fn read_body_of(
    client: &HubClient,
    id: &ElectionId,
    env: &BallotEnvelope,
    listed: &Digest,
    max: usize,
) -> Result<Option<(Vec<u8>, bool)>, SdkError> {
    let bare = BallotEnvelope {
        validity_proof: None,
        ..env.clone()
    };
    // One whole read at the end serves every fallback, so the spawned future stays small.
    let mut ranged = false;
    if let Ok(mut bytes) = body_bytes(&bare) {
        match client.body_from(id, listed, bytes.len(), max).await {
            Err(SdkError::Transport(_)) => {}
            Err(e) => return Err(e),
            Ok(None) => return Ok(None),
            Ok(Some(BodyPart::Whole(whole))) => return Ok(Some((whole, false))),
            Ok(Some(BodyPart::From(proof))) => {
                bytes.extend_from_slice(&proof);
                if bytes.len() <= max && body_hash(&bytes) == *listed {
                    return Ok(Some((bytes, true)));
                }
                ranged = true;
            }
        }
    }
    Ok(client.body(id, listed, max).await?.map(|b| (b, ranged)))
}

/// A spawned body read.
type BodyTask = rt::Task<Result<Option<Vec<u8>>, SdkError>>;

/// A spawned read of a body rebuilt from its envelope.
type RebuiltTask = rt::Task<Result<Option<(Vec<u8>, bool)>, SdkError>>;

/// Bodies of the packages each batch adds, read while its envelopes are held so only the proofs
/// travel ([`read_body_of`]), checked as they arrive. One read probes `Range` first, awaited by the
/// next batch; the rest of its batch, and every body from a server that ignores it, is read after
/// `settle`.
struct InPass<'v> {
    client: HubClient,
    id: ElectionId,
    max: usize,
    v: &'v dyn BallotValidator,
    inflight: VecDeque<(usize, CountedBody, RebuiltTask)>,
    got: Vec<(usize, CountedBody, Option<Vec<u8>>)>,
    read: Vec<(usize, Read)>,
    checked: u64,
    /// Whether the server answered a range; `None` until a read tells.
    ranged: Option<bool>,
}

impl<'v> InPass<'v> {
    fn new(client: &HubClient, id: &ElectionId, max: usize, v: &'v dyn BallotValidator) -> Self {
        InPass {
            client: client.clone(),
            id: *id,
            max,
            v,
            inflight: VecDeque::new(),
            got: Vec::new(),
            read: Vec::new(),
            checked: 0,
            ranged: None,
        }
    }

    /// Starts the reads of the packages `envelopes`' batch added, at most [`BODY_WINDOW`] in
    /// flight, and checks what has arrived.
    async fn add(
        &mut self,
        s: &Stream<'_>,
        added: Vec<(usize, CountedBody)>,
        envelopes: &[BallotEnvelope],
    ) -> Result<(), SdkError> {
        // The probe's answer is worth one round trip: batches come faster than a body read, and
        // each body skipped while it is out is read whole after `settle`.
        if self.ranged.is_none() && !added.is_empty() && !self.inflight.is_empty() {
            self.wait_one().await?;
        }
        for (arrival, b) in added {
            match self.ranged {
                Some(false) => break,
                None if !self.inflight.is_empty() => continue,
                _ => {}
            }
            let (Some(env), Some(listed)) = (
                usize::try_from(b.position)
                    .ok()
                    .and_then(|i| envelopes.get(i)),
                b.listed,
            ) else {
                continue;
            };
            while self.inflight.len() >= BODY_WINDOW {
                self.wait_one().await?;
                if self.got.len() >= BODY_WINDOW {
                    self.check(s);
                }
            }
            let (client, id, max, env) = (self.client.clone(), self.id, self.max, env.clone());
            let task =
                rt::spawn(async move { read_body_of(&client, &id, &env, &listed, max).await });
            self.inflight.push_back((arrival, b, task));
        }
        while let Some((_, _, t)) = self.inflight.front_mut() {
            let Some(r) = t.try_join() else { break };
            if let Some((arrival, b, _)) = self.inflight.pop_front() {
                self.keep(arrival, b, r.and_then(|r| r)?);
            }
        }
        self.check(s);
        Ok(())
    }

    async fn wait_one(&mut self) -> Result<(), SdkError> {
        if let Some((arrival, b, mut t)) = self.inflight.pop_front() {
            let r = t.join().await.and_then(|r| r)?;
            self.keep(arrival, b, r);
        }
        Ok(())
    }

    fn keep(&mut self, arrival: usize, b: CountedBody, read: Option<(Vec<u8>, bool)>) {
        if let Some((_, ranged)) = &read {
            self.ranged = Some(self.ranged.unwrap_or(true) && *ranged);
        }
        self.got.push((arrival, b, read.map(|(body, _)| body)));
    }

    fn check(&mut self, s: &Stream<'_>) {
        if self.got.is_empty() {
            return;
        }
        let got = std::mem::take(&mut self.got);
        // Every read body has its address: `add` starts no read without one.
        let items: Vec<_> = (got.iter())
            .filter_map(|(arrival, b, body)| Some((*arrival, b, b.listed.as_ref()?, body)))
            .collect();
        let outcomes = check_bodies(s, self.v, self.max, &items);
        for ((arrival, _, _, body), r) in items.iter().zip(outcomes) {
            let r = match (r, body) {
                (Err(e), _) => Read::Refuted(e),
                (Ok(()), Some(_)) => Read::Checked,
                (Ok(()), None) => Read::Missing,
            };
            self.checked += u64::from(matches!(r, Read::Checked));
            self.read.push((*arrival, r));
        }
    }

    /// Every read waited for and checked: each outcome by arrival index, and the proofs checked.
    async fn finish(mut self, s: &Stream<'_>) -> Result<(Vec<(usize, Read)>, u64), SdkError> {
        while !self.inflight.is_empty() {
            self.wait_one().await?;
            if self.got.len() >= BODY_WINDOW {
                self.check(s);
            }
        }
        self.check(s);
        Ok((self.read, self.checked))
    }
}

/// Body reads run by spawned tasks, in order, at most [`BODY_WINDOW`] in flight, so they go on
/// while the caller checks the bodies already read; dropping it aborts the rest.
struct BodyReads {
    client: HubClient,
    id: ElectionId,
    max: usize,
    todo: std::vec::IntoIter<Digest>,
    inflight: VecDeque<BodyTask>,
}

impl BodyReads {
    fn new(client: &HubClient, id: &ElectionId, max: usize, hashes: Vec<Digest>) -> Self {
        let mut r = BodyReads {
            client: client.clone(),
            id: *id,
            max,
            todo: hashes.into_iter(),
            inflight: VecDeque::new(),
        };
        r.fill();
        r
    }

    fn fill(&mut self) {
        while self.inflight.len() < BODY_WINDOW {
            let Some(h) = self.todo.next() else { return };
            let (client, id, max) = (self.client.clone(), self.id, self.max);
            self.inflight
                .push_back(rt::spawn(async move { client.body(&id, &h, max).await }));
        }
    }

    /// The next body in order, waiting for it; `None` past the last.
    async fn next(&mut self) -> Option<Result<Option<Vec<u8>>, SdkError>> {
        let mut task = self.inflight.pop_front()?;
        let read = task.join().await.and_then(|r| r);
        self.fill();
        Some(read)
    }

    /// The next body in order if it is already read.
    fn ready(&mut self) -> Option<Result<Option<Vec<u8>>, SdkError>> {
        let read = self.inflight.front_mut()?.try_join()?.and_then(|r| r);
        self.inflight.pop_front();
        self.fill();
        Some(read)
    }
}

/// The check of each read body against its address, `Ok` for one not served. Both proof paths
/// share this one instantiation of `parallel::map`, which keeps the wasm small.
fn check_bodies(
    s: &Stream<'_>,
    v: &dyn BallotValidator,
    max: usize,
    items: &[(usize, &CountedBody, &Digest, &Option<Vec<u8>>)],
) -> Vec<Result<(), VerifyError>> {
    cpu(|| {
        parallel::map(items, s.threads, |(_, b, h, body)| match body {
            Some(bytes) => s.check_body(v, b, &open_listed(&b.digest, h, bytes, max)?),
            None => Ok(()),
        })
    })
}

/// The body listed for package `digest`, opened against its address.
fn open_listed(
    digest: &Digest,
    listed: &Digest,
    body: &[u8],
    max: usize,
) -> Result<BallotEnvelope, VerifyError> {
    open_body(body, listed, None, max).map_err(|e| VerifyError::BadBody {
        digest: *digest,
        reason: e.to_string(),
    })
}

/// The online check of the counted packages' bodies, as [`Bodies::check`] says.
struct Bodies<'c, 'p> {
    client: &'c HubClient,
    id: &'c ElectionId,
    max: usize,
    progress: Option<OnProgress<'p>>,
    done: Progress,
}

impl Bodies<'_, '_> {
    /// Each counted body not in `read` (the pass's, by log index) read, opened and its proof
    /// checked while the next are read; then `proofs_root` from the listed addresses, the paths
    /// read only on a mismatch. Errors in log order; returns the first counted body not served.
    async fn check(
        &mut self,
        s: &Stream<'_>,
        v: &dyn BallotValidator,
        mut read: Vec<Option<Read>>,
    ) -> Result<Option<Digest>, Stop> {
        let bodies = s.counted_bodies();
        let listed = bodies
            .iter()
            .map(|b| b.listed.ok_or(VerifyError::BatchDataMismatch(b.batch_no)))
            .collect::<Result<Vec<_>, _>>()?;
        let mut pre: Vec<Option<Read>> = (s.counted_at().iter())
            .map(|&at| read.get_mut(at).and_then(Option::take))
            .collect();
        // Bodies before the first refutation the pass found are read here if it did not.
        let refuted = pre.iter().position(|r| matches!(r, Some(Read::Refuted(_))));
        let todo: Vec<usize> = (0..bodies.len())
            .filter(|&i| matches!(pre.get(i), Some(None)) && refuted.is_none_or(|j| i < j))
            .collect();
        self.done.phase = Phase::Proofs;
        self.done.batches_done = 0;
        self.done.batches_total = u32::try_from(todo.len()).unwrap_or(u32::MAX);
        if let Some(f) = self.progress {
            f(self.done);
        }
        let hashes: Vec<Digest> = (todo.iter())
            .filter_map(|&i| listed.get(i).copied())
            .collect();
        let mut reads = BodyReads::new(self.client, self.id, self.max, hashes);
        let mut at = 0;
        while let Some(first) = reads.next().await {
            // The bodies read so far, up to a failed read, which is reported after their checks.
            let (mut got, mut failed) = (Vec::new(), None);
            let mut next = Some(first);
            while let Some(r) = next {
                match r {
                    Ok(body) => got.push(body),
                    Err(e) => {
                        failed = Some(e);
                        break;
                    }
                }
                next = (got.len() < BODY_WINDOW).then(|| reads.ready()).flatten();
            }
            let end = at + got.len();
            let Some(part) = todo.get(at..end) else {
                return Err(SdkError::InvalidInput("more bodies read than listed").into());
            };
            at = end;
            let items: Vec<_> = (part.iter())
                .zip(&got)
                .filter_map(|(&i, body)| Some((i, bodies.get(i)?, listed.get(i)?, body)))
                .collect();
            let checked = check_bodies(s, v, self.max, &items);
            for ((i, _, _, body), r) in items.iter().zip(checked) {
                r?;
                if body.is_none() {
                    if let Some(slot) = pre.get_mut(*i) {
                        *slot = Some(Read::Missing);
                    }
                } else {
                    self.done.proofs_checked += 1;
                }
            }
            self.done.batches_done = self
                .done
                .batches_done
                .saturating_add(u32::try_from(part.len()).unwrap_or(u32::MAX));
            if let Some(f) = self.progress {
                f(self.done);
            }
            if let Some(e) = failed {
                return Err(e.into());
            }
        }
        if let Some(Some(Read::Refuted(e))) = refuted.and_then(|j| pre.get_mut(j)).map(Option::take)
        {
            return Err(e.into());
        }
        // The pass's misses and the reads' together, in log order.
        let mut missing = BTreeSet::new();
        let mut first_missing = None;
        for (b, r) in bodies.iter().zip(&pre) {
            if let Some(Read::Missing) = r {
                missing.insert(b.digest);
                first_missing.get_or_insert(b.digest);
            }
        }
        if let Some(root) = s.proofs_root() {
            let pairs = bodies.iter().zip(&listed).map(|(b, h)| (b.digest, *h));
            if proofs_root_of(pairs) != root {
                return Err(self
                    .substituted(&bodies, &listed, &root, &missing)
                    .await?
                    .into());
            }
        }
        Ok(first_missing)
    }

    /// The first counted package (log order) whose listed body, checked above, is not the leaf
    /// its `proofs_path` proves under `root`; a root no path explains is `ProofsRootMismatch`.
    async fn substituted(
        &self,
        bodies: &[CountedBody],
        listed: &[Digest],
        root: &Digest,
        missing: &BTreeSet<Digest>,
    ) -> Result<VerifyError, SdkError> {
        use futures_util::StreamExt;
        let count = u64::try_from(bodies.len()).unwrap_or(u64::MAX);
        let todo: Vec<_> = (bodies.iter().zip(listed))
            .filter(|(b, _)| !missing.contains(&b.digest))
            .collect();
        let reads: Vec<_> = (todo.iter())
            .map(|(b, _)| self.client.counted(self.id, &b.digest))
            .collect();
        let mut reads = std::pin::pin!(futures_util::stream::iter(reads).buffered(BODY_WINDOW));
        for (b, h) in &todo {
            let Some(r) = reads.next().await else { break };
            // A route that serves no usable path names nothing; the mismatch still stands.
            let served = match r {
                Ok(r) => r.body,
                Err(SdkError::Api(e)) if e.code == ErrorCode::NotFound => None,
                Err(SdkError::Decode(_) | SdkError::Http { status: 404, .. }) => None,
                Err(e) => return Err(e),
            };
            if let Some(leaf) = served
                && leaf.body_hash != **h
                && verify_path(root, count, &b.digest, &leaf.body_hash, &leaf.proofs_path)
            {
                return Ok(VerifyError::Substituted { digest: b.digest });
            }
        }
        Ok(TallyError::ProofsRootMismatch.into())
    }
}

/// Sets each envelope's proof from the body listed for it, when the hub serves one; the body
/// must hold that same envelope.
async fn attach_proofs(
    client: &HubClient,
    id: &ElectionId,
    max: usize,
    envelopes: &mut [BallotEnvelope],
    listed: &[Digest],
) -> Result<(), SdkError> {
    let read = {
        use futures_util::{StreamExt, TryStreamExt};
        // The futures are built up front, not in a stream's `map` closure: that closure makes
        // the future fail `Send` ("not general enough"). They do nothing until polled.
        let reads: Vec<_> = (envelopes.iter().zip(listed))
            .map(|(env, h)| read_body_of(client, id, env, h, max))
            .collect();
        futures_util::stream::iter(reads)
            .buffered(BODY_WINDOW)
            .try_collect::<Vec<_>>()
            .await?
    };
    for ((env, h), body) in envelopes.iter_mut().zip(listed).zip(read) {
        let Some((bytes, _)) = body else { continue };
        let digest = pkg_digest(&env.package);
        let mut opened = open_listed(&digest, h, &bytes, max)?;
        let proof = opened.validity_proof.take();
        if opened != *env {
            return Err(VerifyError::BadBody {
                digest,
                reason: "holds another envelope".into(),
            }
            .into());
        }
        env.validity_proof = proof;
    }
    Ok(())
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
            // A summary from before protocol 14 has no proofs root: the certificate's absence of
            // one decides, and the request's is then not read (`check::requested_freeze`).
            let summary = FreezeSummary {
                proofs_root: Some(summary.proofs_root.unwrap_or_default()),
                ..summary
            };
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
        VerifyError::Tally(match e {
            ComplaintError::NeedsPolicy => TallyError::ComplaintNeedsPolicy {
                index,
                digest: pkg.digest(),
            },
            e => TallyError::BadComplaint {
                index,
                digest: pkg.digest(),
                reason: e.to_string(),
            },
        })
    })
}

/// The [`ElectionData`] of a closed election, as served, without its freeze evidence.
pub async fn fetch_election_data(
    client: &HubClient,
    id: &ElectionId,
) -> Result<ElectionData, SdkError> {
    fetch_data(client, id, false).await
}

/// [`fetch_election_data`], with `ballot_proofs` every envelope with the proof of the body the hub
/// lists for it, if it still holds one. The log's chain and each batch's `D_b` are checked
/// first, so a broken log costs no batch download.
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
    let mut pages = LogPages::new(client, *id, Some(manifest.batch_count));
    let mut log = Vec::new();
    while let Some(page) = pages.next().await? {
        log.extend(page);
    }
    check_chain(&key_set, &manifest, &log)?;
    let threads = parallel::threads(MAX_PROOF_THREADS);
    let max = max_body_len(&key_set.params);
    let numbers = log.iter().map(|e| e.batch_no).collect();
    let mut fetch = Prefetch::new(client, id, ballot_proofs, numbers);
    let mut batches = Vec::with_capacity(log.len());
    for entry in &log {
        let (mut envelopes, listed) = fetch
            .next()
            .await?
            .ok_or(SdkError::InvalidInput("a logged batch was not fetched"))?;
        cpu(|| check_batch(&key_set.params, &entry.into(), &envelopes, threads))?;
        if listed.len() != envelopes.len() {
            return Err(VerifyError::BatchDataMismatch(entry.batch_no).into());
        }
        if ballot_proofs {
            attach_proofs(client, id, max, &mut envelopes, &listed).await?;
        }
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
