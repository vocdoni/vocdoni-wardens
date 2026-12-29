//! Election groups (SPEC.md "Election groups"): reading a group's manifest and amendments,
//! routing a voter to its shard, and `verify_group`, which checks every shard against the
//! pinned manifest and the trusted wardens, sums the covered tallies and names every shard and
//! voter not covered.
mod judge;
#[cfg(not(target_arch = "wasm32"))]
mod organize;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use wardens_ballot::mode::BallotMode;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::validator::{PolicyValidator, policy_of};
use wardens_protocol::complaint::ComplaintVerifier;
use wardens_protocol::group::{
    AmendCause, EARLY_CLOSE_SLACK, GroupAmend, GroupError, GroupManifest, RULE_HASH, ShardCode,
    ShardParamsFault, ShardRule, SignedGroupObject, UrlPolicy, check_shard_params, open_amend,
    open_manifest, open_result, state_of_code,
};
use wardens_protocol::params::{ElectionParams, TrustedWardens, census_root};
use wardens_protocol::state::{ElectionState, FailReason};
use wardens_protocol::tally::Consistency;
use wardens_protocol::validator::BallotValidator;
use wardens_protocol::wire::{GroupKind, GroupObject};
use wardens_protocol::{Digest, ElectionId, VoterId};

pub use judge::{ShardResult, judge};
#[cfg(not(target_arch = "wasm32"))]
pub use organize::{
    CreatedGroup, GroupSpec, ShardPlan, WatchOptions, amend_shard, create_group, create_group_with,
    post_result, split_by_hash, watch_group,
};

use crate::client::HubClient;
use crate::error::{SdkError, VerifyError};
use crate::metadata::{group_of, validate_metadata};
use crate::rt;
use crate::verifier::{CheckOptions, CheckedElection, verify_election_with};

/// Why a group cannot be checked at all: only its manifest is ever an error.
#[derive(Debug, thiserror::Error)]
pub enum GroupCheckError {
    #[error("manifest: {0}")]
    Manifest(#[from] GroupError),
    #[error("the manifest is not the pinned one")]
    ManifestMismatch,
    #[error("the hub serves no manifest with the pinned digest")]
    NotServed,
    #[error("no complaint verifier: a shard cannot be checked without one")]
    NoComplaintVerifier,
    #[error(transparent)]
    Fetch(#[from] SdkError),
}

/// Hub clients by URL. Server-side readers take URLs from an allowlist only.
pub trait HubDirectory: Sync {
    fn client(&self, url: &str) -> Result<HubClient, SdkError>;
}

/// Clients for any URL a checked manifest names, or only for `allow`.
#[derive(Clone, Debug)]
pub struct Hubs {
    timeout: Duration,
    allow: Option<BTreeSet<String>>,
}

impl Hubs {
    pub fn any(timeout: Duration) -> Hubs {
        Hubs {
            timeout,
            allow: None,
        }
    }

    /// URLs compare without a trailing `/`.
    pub fn allowlist(urls: impl IntoIterator<Item = String>, timeout: Duration) -> Hubs {
        Hubs {
            timeout,
            allow: Some(
                urls.into_iter()
                    .map(|u| u.trim_end_matches('/').to_string())
                    .collect(),
            ),
        }
    }
}

impl HubDirectory for Hubs {
    fn client(&self, url: &str) -> Result<HubClient, SdkError> {
        if self
            .allow
            .as_ref()
            .is_some_and(|a| !a.contains(url.trim_end_matches('/')))
        {
            return Err(SdkError::InvalidInput("hub URL not in the allowlist"));
        }
        HubClient::new(url, self.timeout)
    }
}

/// A group as one hub serves it: the pinned manifest and the amendments of it found there.
#[derive(Clone, Debug)]
pub struct GroupView {
    pub manifest: GroupManifest,
    pub signed: SignedGroupObject,
    pub digest: Digest,
    pub amendments: Vec<GroupAmend>,
}

/// The manifest with digest `pinned` among `objects` (a hub's `GET /v1/groups/{id}`), checked,
/// with every checked amendment of it there.
pub fn open_group_objects(
    objects: &[GroupObject],
    group_id: &Digest,
    pinned: &Digest,
    urls: UrlPolicy,
) -> Result<GroupView, GroupCheckError> {
    let signed = objects
        .iter()
        .filter(|o| o.kind == GroupKind::Manifest)
        .find(|o| wardens_protocol::group::manifest_digest(&o.object.bytes) == *pinned)
        .map(|o| o.object.clone())
        .ok_or(GroupCheckError::NotServed)?;
    let (manifest, digest) = open_manifest(&signed, urls)?;
    if manifest.group_id != *group_id {
        return Err(GroupCheckError::ManifestMismatch);
    }
    let amendments = objects
        .iter()
        .filter(|o| o.kind == GroupKind::Amend)
        .filter_map(|o| open_amend(&o.object, &manifest, &digest, urls).ok())
        .collect();
    Ok(GroupView {
        manifest,
        signed,
        digest,
        amendments,
    })
}

/// `fetchGroup`: the group `group_id` with the pinned manifest, as `client`'s hub serves it.
pub async fn fetch_group(
    client: &HubClient,
    group_id: &Digest,
    pinned: &Digest,
    urls: UrlPolicy,
) -> Result<GroupView, GroupCheckError> {
    let objects = client.groups(group_id).await?;
    rt::cpu(|| open_group_objects(&objects, group_id, pinned, urls))
}

/// The shard of `voter` under the hash rule; `None` under the district rule, where the link
/// names the shard.
pub fn shard_for(m: &GroupManifest, voter: &VoterId) -> Option<u16> {
    (m.rule == RULE_HASH).then(|| m.shard_of(voter))
}

/// The election a shard runs as now: the original, or its last rerun.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attempt {
    pub election_id: ElectionId,
    pub urls: Vec<String>,
    pub attempt: u16,
}

/// Follows the amendments of `index` from the manifest's election: attempt `k` must replace
/// attempt `k − 1`'s election. Two amendments for one attempt stop the chain (`None`): a voter
/// app shows the fork, never picks a side.
pub fn current_attempt(view: &GroupView, index: u16) -> Option<Attempt> {
    let entry = view.manifest.shard(index)?;
    let mut cur = Attempt {
        election_id: entry.election_id,
        urls: entry.urls.clone(),
        attempt: 0,
    };
    let chain = chain_of(&view.amendments, index);
    for k in 1u16.. {
        match chain.get(&k).map(Vec::as_slice) {
            None => break,
            Some([a]) if a.prev_election_id == cur.election_id => {
                cur = Attempt {
                    election_id: a.election_id,
                    urls: a.urls.clone(),
                    attempt: k,
                };
            }
            Some(_) => return None,
        }
    }
    Some(cur)
}

/// The amendments of `index` by attempt, each distinct one once.
fn chain_of(amendments: &[GroupAmend], index: u16) -> BTreeMap<u16, Vec<GroupAmend>> {
    let mut out: BTreeMap<u16, Vec<GroupAmend>> = BTreeMap::new();
    for a in amendments.iter().filter(|a| a.index == index) {
        let v = out.entry(a.attempt).or_default();
        if !v.contains(a) {
            v.push(a.clone());
        }
    }
    out
}

/// The rule bytes of [`wardens_protocol::group::GroupCommon::policy`]: the postcard encoding of
/// the ballot mode, then the weight bound (u64 LE).
pub fn group_rules(mode: &BallotMode, max_weight: u64) -> Result<Vec<u8>, SdkError> {
    let mut out = wardens_protocol::wire::encode(mode)?;
    out.extend_from_slice(&max_weight.to_le_bytes());
    Ok(out)
}

/// The ballot mode of [`group_rules`] bytes; `None` when they are not that encoding.
pub fn group_mode(rules: &[u8]) -> Option<BallotMode> {
    let mode = rules.get(..rules.len().checked_sub(8)?)?;
    wardens_protocol::wire::decode(mode).ok()
}

/// What a watcher saw a shard do before `end − 60 s` (`wardens-cli watch group`): it was
/// closing or later, or served a final manifest, a result or partials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub index: u16,
    #[serde(with = "hex32_serde")]
    pub election_id: ElectionId,
    /// Unix seconds, the watcher's clock.
    pub at: u64,
    pub what: String,
}

mod hex32_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        wardens_protocol::wire::parse_hex32(&s).map_err(serde::de::Error::custom)
    }
}

/// How [`verify_group`] checks.
#[derive(Clone, Copy)]
pub struct GroupOptions<'a> {
    /// Shards checked at once (default 4).
    pub parallel: usize,
    /// Longest check of one shard over all its URLs (default 30 min); past it, `Unavailable`.
    pub shard_deadline: Duration,
    pub urls: UrlPolicy,
    /// Every shard's complaints; [`verify_group`] refuses to run without it.
    pub complaints: Option<&'a dyn ComplaintVerifier>,
    /// Every shard's ballot proofs, each shard's policy registered in it once bound to the
    /// shard's params; `None` leaves them unchecked.
    pub validator: Option<&'a dyn PolicyValidator>,
    /// A watcher's report: a shard seen closing early is `ClosedEarly`.
    pub observations: &'a [Observation],
}

impl Default for GroupOptions<'_> {
    fn default() -> Self {
        GroupOptions {
            parallel: 4,
            shard_deadline: Duration::from_secs(30 * 60),
            urls: UrlPolicy::default(),
            complaints: None,
            validator: None,
            observations: &[],
        }
    }
}

/// Why a shard's data does not fit the group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "detail")]
pub enum ShardFault {
    /// Its params do not fit its manifest entry or the common params.
    Params(String),
    /// Its policy is missing, does not bind its params or is not the group's.
    Policy(String),
    /// Its description is missing, invalid or names another group, index or attempt.
    Description(String),
    /// Its hub holds no manifest byte-equal to the pinned one.
    Manifest,
    /// This many census entries are not of its shard (hash rule).
    Partition(u64),
    /// Its census shares a voter with shard `with` (district rule).
    Overlap(u16),
    /// Its amendments fork, skip an attempt, or replace an election that does not fit the cause.
    Amendment(String),
    /// Its election does not verify.
    Verify(String),
}

/// Why a shard is not covered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "detail")]
pub enum Gap {
    Failed(String),
    Unfinished,
    Unavailable,
    ClosedEarly,
    Invalid(ShardFault),
}

impl Gap {
    pub fn code(&self) -> ShardCode {
        match self {
            Gap::Failed(_) => ShardCode::Failed,
            Gap::Unfinished => ShardCode::Unfinished,
            Gap::Unavailable => ShardCode::Unavailable,
            Gap::ClosedEarly => ShardCode::ClosedEarly,
            Gap::Invalid(_) => ShardCode::Invalid,
        }
    }
}

/// A shard that is not covered: its final election, its census size and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotCovered {
    pub index: u16,
    #[serde(with = "hex32_serde")]
    pub election_id: ElectionId,
    pub voters: u32,
    pub reason: Gap,
}

/// A shard that ran more than once: every election in order with its state (`None` when it
/// could not be read) and the cause of each rerun.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Rerun {
    pub index: u16,
    pub attempts: Vec<(String, Option<String>)>,
    pub causes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    tag = "kind"
)]
pub enum GroupStatus {
    /// Every shard covered.
    Complete { reruns: Vec<Rerun> },
    /// `totals` is a partial sum over the covered shards.
    Incomplete {
        not_covered: Vec<NotCovered>,
        voters_not_covered: u64,
        reruns: Vec<Rerun>,
    },
}

impl GroupStatus {
    pub fn is_complete(&self) -> bool {
        !matches!(self, GroupStatus::Incomplete { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase", tag = "kind", content = "index")]
pub enum GroupWarning {
    /// Fewer than 1,000 counted ballots: its public tally reveals much.
    SmallShard(u16),
    /// Hash rule: its turnout is more than 6σ from the group's.
    TurnoutOutlier(u16),
    /// The shard was rerun under an amendment: its count is a rerun's (ruling R17).
    Amended(u16),
}

/// One shard's report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShardOutcome {
    pub index: u16,
    #[serde(with = "hex32_serde")]
    pub election_id: ElectionId,
    pub attempt: u16,
    pub code: ShardCode,
    pub state: Option<String>,
    pub consistency: Option<String>,
    pub logged: u64,
    pub voters: u64,
    pub counted: u64,
    pub longest_gap: u64,
    pub tally: Vec<u64>,
    /// The URL whose answer is reported, and every URL tried with what it gave.
    pub url: Option<String>,
    pub tried: Vec<(String, String)>,
}

/// What [`verify_group`] found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupOutcome {
    #[serde(with = "hex32_serde")]
    pub group_id: Digest,
    #[serde(with = "hex32_serde")]
    pub manifest_digest: Digest,
    pub status: GroupStatus,
    /// Per field, over the covered shards (all of them unless `Incomplete`), each shard's lane
    /// tally decoded with its own packing first.
    pub totals: Vec<u128>,
    pub shards: Vec<ShardOutcome>,
    pub warnings: Vec<GroupWarning>,
    #[serde(with = "hex32_serde")]
    pub transcript: Digest,
    /// Only a complete outcome's transcript is signable.
    pub signable: bool,
    /// Transcripts the organizer signed, as the shard hubs serve them; whether one is ours.
    pub signed_transcripts: Vec<String>,
    pub transcript_signed: bool,
    /// Hub URLs that did not answer the amendment read: an amendment there was not seen.
    pub unasked: Vec<String>,
}

/// The group's every shard checked against `body` (the manifest, whose digest must be `pinned`)
/// and `trusted`; a faulty shard is reported and the rest summed. Only the manifest itself is an
/// error. Shards run `opts.parallel` at a time, each within `opts.shard_deadline`.
pub async fn verify_group(
    hubs: &dyn HubDirectory,
    body: &SignedGroupObject,
    pinned: &Digest,
    trusted: &TrustedWardens,
    opts: GroupOptions<'_>,
) -> Result<GroupOutcome, GroupCheckError> {
    let complaints = opts
        .complaints
        .ok_or(GroupCheckError::NoComplaintVerifier)?;
    let (m, digest) = rt::cpu(|| open_manifest(body, opts.urls))?;
    if digest != *pinned {
        return Err(GroupCheckError::ManifestMismatch);
    }
    let read = collect_amendments(hubs, &m, &digest, opts).await;
    let ctx = Ctx {
        hubs,
        m: &m,
        body,
        digest,
        trusted,
        opts,
        complaints,
        amendments: &read.found,
        answered: &read.answered,
    };
    let mut results: Vec<ShardResult> =
        futures_util::stream::iter((0..m.shard_count()).map(|i| ctx.shard_in_time(i)))
            .buffered(opts.parallel.max(1))
            .collect()
            .await;
    check_overlaps(&ctx, &mut results).await;
    let mut outcome = judge(&m, digest, results);
    outcome.unasked = read.unasked;
    Ok(outcome)
}

/// What the amendment reads found: the amendments, the URLs that answered and those that did not.
pub(crate) struct AmendmentRead {
    pub found: Vec<GroupAmend>,
    pub answered: BTreeSet<String>,
    pub unasked: Vec<String>,
}

/// Every distinct amendment of the pinned manifest that the listed hubs serve, read
/// `opts.parallel` at a time within `opts.shard_deadline` as a whole; the URLs that gave no
/// answer are named, never skipped silently.
pub(crate) async fn collect_amendments(
    hubs: &dyn HubDirectory,
    m: &GroupManifest,
    digest: &Digest,
    opts: GroupOptions<'_>,
) -> AmendmentRead {
    let mut todo: Vec<String> = m.shards.iter().flat_map(|s| s.urls.clone()).collect();
    let mut read = AmendmentRead {
        found: Vec::new(),
        answered: BTreeSet::new(),
        unasked: Vec::new(),
    };
    let mut seen = BTreeSet::new();
    let mut late = std::pin::pin!(rt::sleep(opts.shard_deadline));
    loop {
        let wave: Vec<String> = todo.drain(..).filter(|u| seen.insert(u.clone())).collect();
        if wave.is_empty() {
            break;
        }
        let gid = m.group_id;
        let fetch = futures_util::stream::iter(wave.clone().into_iter().map(|url| async move {
            let objects = match hubs.client(&url) {
                Ok(c) => c.groups(&gid).await.ok(),
                Err(_) => None,
            };
            (url, objects)
        }))
        .buffer_unordered(opts.parallel.max(1))
        .collect::<Vec<_>>();
        let fetch = std::pin::pin!(fetch);
        let answers = match futures_util::future::select(fetch, late.as_mut()).await {
            futures_util::future::Either::Left((answers, _)) => answers,
            futures_util::future::Either::Right(_) => {
                read.unasked.extend(wave);
                break;
            }
        };
        for (url, objects) in answers {
            let Some(objects) = objects else {
                read.unasked.push(url);
                continue;
            };
            read.answered.insert(url);
            for o in objects.iter().filter(|o| o.kind == GroupKind::Amend) {
                if let Ok(a) = open_amend(&o.object, m, digest, opts.urls)
                    && !read.found.contains(&a)
                {
                    todo.extend(a.urls.iter().cloned());
                    read.found.push(a);
                }
            }
        }
    }
    read.unasked.sort();
    read.unasked.dedup();
    read
}

/// What every shard check shares.
struct Ctx<'a> {
    hubs: &'a dyn HubDirectory,
    m: &'a GroupManifest,
    body: &'a SignedGroupObject,
    digest: Digest,
    trusted: &'a TrustedWardens,
    opts: GroupOptions<'a>,
    complaints: &'a dyn ComplaintVerifier,
    amendments: &'a [GroupAmend],
    /// URLs that answered the amendment read.
    answered: &'a BTreeSet<String>,
}

/// How far a shard's check got: what a deadline reports.
struct Progress {
    election_id: ElectionId,
    attempt: u16,
    history: Vec<(ElectionId, Option<ElectionState>, AmendCause)>,
}

/// The election a check targets.
struct Target {
    election_id: ElectionId,
    urls: Vec<String>,
    params_digest: Digest,
    attempt: u16,
}

fn state_name(s: ElectionState) -> String {
    s.as_db_str().to_string()
}

impl Ctx<'_> {
    async fn shard_in_time(&self, index: u16) -> ShardResult {
        let entry = self.m.shard(index);
        let progress = std::sync::Mutex::new(Progress {
            election_id: entry.map(|e| e.election_id).unwrap_or_default(),
            attempt: 0,
            history: Vec::new(),
        });
        let check = std::pin::pin!(self.shard(index, &progress));
        let late = std::pin::pin!(rt::sleep(self.opts.shard_deadline));
        match futures_util::future::select(check, late).await {
            futures_util::future::Either::Left((r, _)) => r,
            futures_util::future::Either::Right(_) => {
                let p = progress
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut r =
                    ShardResult::uncovered(index, p.election_id, p.attempt, Gap::Unavailable);
                r.size = entry.map_or(0, |e| e.size);
                r.history = p.history.clone();
                r.tried.push(("*".into(), "shard deadline passed".into()));
                r
            }
        }
    }

    /// The chain of attempts, each replaced election checked against its amendment's cause,
    /// then the final election; `progress` follows it for a deadline.
    async fn shard(&self, index: u16, progress: &std::sync::Mutex<Progress>) -> ShardResult {
        let Some(entry) = self.m.shard(index) else {
            return ShardResult::uncovered(index, [0; 32], 0, Gap::Unavailable);
        };
        if !entry.urls.iter().any(|u| self.answered.contains(u)) {
            let mut r = ShardResult::uncovered(index, entry.election_id, 0, Gap::Unavailable)
                .because("no URL of the shard answered the amendment read".into());
            r.size = entry.size;
            return r;
        }
        let mut cur = Target {
            election_id: entry.election_id,
            urls: entry.urls.clone(),
            params_digest: entry.params_digest,
            attempt: 0,
        };
        let mut history: Vec<(ElectionId, Option<ElectionState>, AmendCause)> = Vec::new();
        let chain = chain_of(self.amendments, index);
        let mut fault = None;
        for k in 1u16.. {
            let a = match chain.get(&k).map(Vec::as_slice) {
                None => break,
                Some([a]) if a.prev_election_id == cur.election_id => a,
                Some([_]) => {
                    fault = Some(format!("attempt {k} does not replace attempt {}", k - 1));
                    break;
                }
                Some(_) => {
                    fault = Some(format!("two amendments for attempt {k}"));
                    break;
                }
            };
            let seen = self.replaced_state(index, &cur, a).await;
            if let Err(why) = cause_fits(a, seen.as_ref()) {
                fault = Some(format!("attempt {k}: {why}"));
            }
            history.push((cur.election_id, seen.and_then(|s| s.state), a.cause));
            cur = Target {
                election_id: a.election_id,
                urls: a.urls.clone(),
                params_digest: a.params_digest,
                attempt: k,
            };
            if let Ok(mut p) = progress.lock() {
                *p = Progress {
                    election_id: cur.election_id,
                    attempt: k,
                    history: history.clone(),
                };
            }
            if fault.is_some() {
                break;
            }
        }
        let mut r = match fault {
            Some(why) => ShardResult::uncovered(
                index,
                cur.election_id,
                cur.attempt,
                Gap::Invalid(ShardFault::Amendment(why)),
            ),
            None => self.final_election(index, &cur).await,
        };
        r.history = history;
        r.size = entry.size;
        r
    }

    /// What a replaced election's hub serves: its state (a claimed inconsistency only once it
    /// verifies as one), whether it holds the manifest and the amendment `a`, and whether it
    /// closed early (a served close before `end − 60 s`, or a watcher saw it); `None` unreachable.
    async fn replaced_state(&self, index: u16, t: &Target, a: &GroupAmend) -> Option<Seen> {
        for url in &t.urls {
            let Ok(client) = self.hubs.client(url) else {
                continue;
            };
            let Ok(info) = client.election(&t.election_id).await else {
                continue;
            };
            let mut state = Some(info.state);
            if info.state == ElectionState::Failed(FailReason::Inconsistent) {
                let proven = verify_election_with(
                    &client,
                    &t.election_id,
                    self.trusted,
                    self.check_options(&info.params),
                )
                .await;
                if !matches!(&proven, Ok(Ok(c)) if c.outcome.state == info.state) {
                    state = None;
                }
            }
            let objects = client
                .group_objects(&t.election_id)
                .await
                .unwrap_or_default();
            let has_manifest = objects.iter().any(|x| x.kind == GroupKind::Manifest);
            let holds_amend = objects.iter().any(|x| {
                x.kind == GroupKind::Amend
                    && open_amend(&x.object, self.m, &self.digest, self.opts.urls).as_ref() == Ok(a)
            });
            let early_at = info.params.end.saturating_sub(EARLY_CLOSE_SLACK);
            let served = info.close_sig.as_ref().is_some_and(|c| {
                c.issued_at < early_at && info.params.verify_close(c, None).is_ok()
            });
            let watched = self
                .opts
                .observations
                .iter()
                .any(|o| o.index == index && o.election_id == t.election_id && o.at < early_at);
            return Some(Seen {
                state,
                has_manifest,
                closed_early: served || watched,
                holds_amend,
            });
        }
        None
    }

    fn check_options<'b>(&'b self, params: &'b ElectionParams) -> CheckOptions<'b> {
        CheckOptions {
            validator: self.opts.validator.map(|v| v as &dyn BallotValidator),
            pinned: Some(params),
            keep_census: true,
            ..CheckOptions::new(self.complaints)
        }
    }

    /// The final election at each of its URLs until one gives a verified final state; else
    /// the first URL's outcome, the others in `tried`.
    async fn final_election(&self, index: u16, t: &Target) -> ShardResult {
        let mut first: Option<ShardResult> = None;
        let mut tried = Vec::new();
        for url in &t.urls {
            let r = match self.hubs.client(url) {
                Ok(client) => self.at(index, t, &client).await,
                Err(e) => ShardResult::uncovered(index, t.election_id, t.attempt, Gap::Unavailable)
                    .because(e.to_string()),
            };
            tried.push((url.clone(), r.summary()));
            // A verified final state, counted or closed early, is the shard's answer.
            if r.covered.is_some() {
                let mut r = r;
                r.url = Some(url.clone());
                r.tried = tried;
                return r;
            }
            if first.is_none() {
                let mut r = r;
                r.url = Some(url.clone());
                first = Some(r);
            }
        }
        let mut r = first.unwrap_or_else(|| {
            ShardResult::uncovered(index, t.election_id, t.attempt, Gap::Unavailable)
        });
        r.tried = tried;
        r
    }

    /// One URL's answer for the final election `t` of shard `index`.
    async fn at(&self, index: u16, t: &Target, client: &HubClient) -> ShardResult {
        let gap = |g| ShardResult::uncovered(index, t.election_id, t.attempt, g);
        let invalid = |f| gap(Gap::Invalid(f));
        let info = match client.election(&t.election_id).await {
            Ok(i) => i,
            Err(e) => return gap(Gap::Unavailable).because(e.to_string()),
        };
        let params = info.params.clone();
        let original = t.attempt == 0;
        if let Err(f) = check_shard_params(self.m, index, &params, &t.params_digest, original) {
            return invalid(ShardFault::Params(f.to_string()));
        }
        // The hub must hold the pinned manifest under this election.
        let objects = match client.group_objects(&t.election_id).await {
            Ok(o) => o,
            Err(e) => return gap(Gap::Unavailable).because(e.to_string()),
        };
        let held = objects
            .iter()
            .any(|o| o.kind == GroupKind::Manifest && o.object.bytes == self.body.bytes);
        if !held {
            return invalid(ShardFault::Manifest);
        }
        let replaced = objects.iter().any(|o| {
            o.kind == GroupKind::Amend
                && open_amend(&o.object, self.m, &self.digest, self.opts.urls)
                    .is_ok_and(|a| a.prev_election_id == t.election_id)
        });
        if replaced {
            return invalid(ShardFault::Amendment(
                "replaced by an amendment this audit did not follow".into(),
            ));
        }
        let signed: Vec<Digest> = objects
            .iter()
            .filter(|o| o.kind == GroupKind::Result)
            .filter_map(|o| open_result(&o.object, self.m, &self.digest).ok())
            .collect();
        // The description is read against the policy, so the policy comes first.
        let fault = |f| match f {
            Fault::Fetch(e) => gap(Gap::Unavailable).because(e),
            Fault::Shard(f) => invalid(f),
        };
        let policy = match self.policy(client, &params, original).await {
            Ok(p) => p,
            Err(f) => return fault(f),
        };
        if let Err(f) = self.description(client, index, t, &policy).await {
            return fault(f);
        }
        let early_at = params.end.saturating_sub(EARLY_CLOSE_SLACK);
        let served_early = info
            .close_sig
            .as_ref()
            .is_some_and(|c| c.issued_at < early_at && params.verify_close(c, None).is_ok());
        let watched_early = self
            .opts
            .observations
            .iter()
            .any(|o| o.index == index && o.election_id == t.election_id && o.at < early_at);
        let checked = verify_election_with(
            client,
            &t.election_id,
            self.trusted,
            self.check_options(&params),
        )
        .await;
        let mut r = match checked {
            Err(SdkError::NotClosed | SdkError::KeySetNotReady) => match info.state {
                s @ ElectionState::Failed(_) => gap(Gap::Failed(state_name(s))),
                _ => gap(Gap::Unfinished),
            },
            Err(e) => gap(Gap::Unavailable).because(e.to_string()),
            Ok(Err(VerifyError::NotVerifiable(s @ ElectionState::Failed(_)))) => {
                gap(Gap::Failed(state_name(s)))
            }
            Ok(Err(VerifyError::NotVerifiable(_))) => gap(Gap::Unfinished),
            Ok(Err(e)) => invalid(ShardFault::Verify(e.to_string())),
            Ok(Ok(c)) => self.covered(index, t, c, &policy),
        };
        r.signed = signed;
        if (served_early || watched_early) && r.is_covered() {
            r.reason = Some(Gap::ClosedEarly);
        }
        r
    }

    /// A checked election: `Failed(Inconsistent)` is failed; a finished one is covered once
    /// its census fits the hash rule and its tally decodes with `policy`'s packing.
    fn covered(
        &self,
        index: u16,
        t: &Target,
        c: CheckedElection,
        policy: &StarkElectionParams,
    ) -> ShardResult {
        let mut r = ShardResult::uncovered(index, t.election_id, t.attempt, Gap::Unfinished);
        r.state = Some(c.outcome.state);
        r.counts = [c.logged, c.voters, c.counted, c.longest_gap];
        if c.outcome.state != ElectionState::Finished {
            r.reason = Some(Gap::Failed(state_name(c.outcome.state)));
            return r;
        }
        let census = c.census.as_deref().unwrap_or_default();
        if self.m.rule == RULE_HASH {
            let rule = ShardRule::new(
                &self.m.organizer_pk,
                &self.m.group_nonce,
                self.m.shard_count(),
            );
            let wrong = rt::cpu(|| census.iter().filter(|v| rule.of(v) != index).count() as u64);
            if wrong > 0 {
                r.reason = Some(Gap::Invalid(ShardFault::Partition(wrong)));
                return r;
            }
        } else {
            r.prefixes = census
                .iter()
                .map(|v| u64::from_le_bytes(*v.first_chunk::<8>().unwrap_or(&[0; 8])))
                .collect();
            r.prefixes.sort_unstable();
        }
        let covered = judge::Covered::decoded(
            c.log_head,
            c.manifest_head,
            c.counted_digest,
            c.outcome.tally,
            c.outcome.consistency,
            &policy.packing(),
            policy.mode.num_fields,
        );
        match covered {
            Ok(covered) => {
                r.reason = None;
                r.covered = Some(covered);
            }
            Err(e) => r.reason = Some(Gap::Invalid(ShardFault::Verify(format!("tally: {e}")))),
        }
        r
    }

    /// The stored description is a valid shard one (`v: 4`) of `policy`, naming this group,
    /// index, `S` and attempt.
    async fn description(
        &self,
        client: &HubClient,
        index: u16,
        t: &Target,
        policy: &StarkElectionParams,
    ) -> Result<(), Fault> {
        let bytes = client
            .metadata(&t.election_id)
            .await
            .map_err(|e| Fault::Fetch(e.to_string()))?
            .ok_or_else(|| Fault::Shard(ShardFault::Description("none stored".into())))?;
        let (doc, _) = validate_metadata(&bytes, policy)
            .map_err(|e| Fault::Shard(ShardFault::Description(e.to_string())))?;
        let want = (self.m.group_id, index, self.m.shard_count(), t.attempt);
        if group_of(&doc) != Some(want) {
            return Err(Fault::Shard(ShardFault::Description(
                "it names another group, index, shard count or attempt".into(),
            )));
        }
        Ok(())
    }

    /// The shard's served policy, bound to its signed `params`; an original attempt's is the
    /// group's.
    async fn policy(
        &self,
        client: &HubClient,
        params: &ElectionParams,
        original: bool,
    ) -> Result<StarkElectionParams, Fault> {
        let shard = |s: &str| Fault::Shard(ShardFault::Policy(s.into()));
        let bytes = client
            .policy(&params.election_id)
            .await
            .map_err(|e| Fault::Fetch(e.to_string()))?
            .ok_or_else(|| shard("no policy served"))?;
        let policy = rt::cpu(|| policy_of(params, &bytes)).map_err(|e| shard(&e.to_string()))?;
        policy_fits(self.m, &policy, original).map_err(Fault::Shard)?;
        if let Some(v) = self.opts.validator {
            v.register(&policy).map_err(|e| shard(&e.to_string()))?;
        }
        // Its suite decides which complaint proofs the shard takes.
        (self.complaints.bind_policy(params, &bytes)).map_err(|e| shard(&e.to_string()))?;
        Ok(policy)
    }
}

enum Fault {
    Fetch(String),
    Shard(ShardFault),
}

/// Every attempt's fields are summed with the others', so a rerun keeps the group's mode too;
/// an original attempt also keeps the group's weight bound.
fn policy_fits(
    m: &GroupManifest,
    policy: &StarkElectionParams,
    original: bool,
) -> Result<(), ShardFault> {
    let shard = |s: &str| ShardFault::Policy(s.into());
    if group_mode(&m.common.policy) != Some(policy.mode) {
        return Err(shard("the ballot mode is not the group's"));
    }
    let rules = group_rules(&policy.mode, policy.max_weight).map_err(|e| shard(&e.to_string()))?;
    if original && rules != m.common.policy {
        return Err(shard("the weight bound is not the group's"));
    }
    Ok(())
}

/// A replaced election as its hub serves it.
struct Seen {
    state: Option<ElectionState>,
    has_manifest: bool,
    /// A served close before `end − 60 s`, or a watcher's observation of one.
    closed_early: bool,
    /// Its hub holds the amendment under it.
    holds_amend: bool,
}

/// The replaced election as seen (`None`: unreachable) against the amendment's cause (ruling
/// R17): one that finished with its manifest is never replaced; but for `unavailable` its hub
/// must answer and hold the amendment, and the election must show the cause.
fn cause_fits(a: &GroupAmend, seen: Option<&Seen>) -> Result<(), String> {
    let Some(s) = seen else {
        return match a.cause {
            AmendCause::Unavailable => Ok(()),
            _ => Err("the replaced election's hub does not answer".into()),
        };
    };
    if s.state == Some(ElectionState::Finished) && s.has_manifest {
        return Err("a shard that finished with its manifest is never replaced".into());
    }
    if a.cause != AmendCause::Unavailable && !s.holds_amend {
        return Err("the replaced election's hub does not hold the amendment".into());
    }
    let stated = state_of_code(a.prev_state);
    let fits = match a.cause {
        AmendCause::Failed => s.state.is_some() && s.state == stated,
        AmendCause::NoManifest => !s.has_manifest,
        AmendCause::ClosedEarly => s.closed_early,
        AmendCause::Unavailable => s.state != Some(ElectionState::Finished),
    };
    if fits {
        Ok(())
    } else {
        Err(format!(
            "the replaced election does not show the cause {:?}",
            a.cause
        ))
    }
}

/// District rule: a voter in two shards makes both `Invalid`. The shards' sorted 8-byte
/// prefixes are merged k-way; equal prefixes are compared in full on a census download that must
/// match the shard's census root and size, else it counts as shared.
async fn check_overlaps(ctx: &Ctx<'_>, results: &mut [ShardResult]) {
    if ctx.m.rule == RULE_HASH {
        return;
    }
    let lists: Vec<(u16, &[u64])> = results
        .iter()
        .filter(|r| r.is_covered())
        .map(|r| (r.index, r.prefixes.as_slice()))
        .collect();
    let pairs = rt::cpu(|| colliding_pairs(&lists));
    for (a, b) in pairs {
        if census_overlap(ctx, results, a, b).await {
            for (i, other) in [(a, b), (b, a)] {
                if let Some(r) = results.iter_mut().find(|r| r.index == i) {
                    r.reason = Some(Gap::Invalid(ShardFault::Overlap(other)));
                }
            }
        }
    }
}

/// Every pair of shards whose sorted prefix lists share a value, by a k-way merge.
fn colliding_pairs(lists: &[(u16, &[u64])]) -> BTreeSet<(u16, u16)> {
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;
    let mut heap: BinaryHeap<Reverse<(u64, usize, usize)>> = lists
        .iter()
        .enumerate()
        .filter_map(|(k, (_, l))| l.first().map(|p| Reverse((*p, k, 0))))
        .collect();
    let mut pairs = BTreeSet::new();
    let mut run: (Option<u64>, BTreeSet<u16>) = (None, BTreeSet::new());
    while let Some(Reverse((p, k, i))) = heap.pop() {
        let Some((shard, list)) = lists.get(k) else {
            continue;
        };
        if run.0 != Some(p) {
            run = (Some(p), BTreeSet::new());
        }
        for other in &run.1 {
            if other != shard {
                pairs.insert((*other.min(shard), *other.max(shard)));
            }
        }
        run.1.insert(*shard);
        if let Some(next) = list.get(i + 1) {
            heap.push(Reverse((*next, k, i + 1)));
        }
    }
    pairs
}

/// Shards `a` and `b` share a voter id. A census that cannot be read again, or that is not the
/// one the shard's manifest entry names, counts as shared: hub bytes are checked, never trusted.
async fn census_overlap(ctx: &Ctx<'_>, results: &[ShardResult], a: u16, b: u16) -> bool {
    let mut sets = Vec::new();
    for i in [a, b] {
        let (Some(r), Some(entry)) = (results.iter().find(|r| r.index == i), ctx.m.shard(i)) else {
            return true;
        };
        let Some(url) = r.url.as_ref() else {
            return true;
        };
        let Ok(client) = ctx.hubs.client(url) else {
            return true;
        };
        let Ok(census) = client.census(&r.election_id).await else {
            return true;
        };
        let matches = rt::cpu(|| {
            u32::try_from(census.len()).ok() == Some(entry.size)
                && census_root(&census).ok() == Some(entry.census_root)
        });
        if !matches {
            return true;
        }
        sets.push(
            census
                .into_iter()
                .map(|e| e.voter_id)
                .collect::<BTreeSet<_>>(),
        );
    }
    match sets.as_slice() {
        [x, y] => !x.is_disjoint(y),
        _ => true,
    }
}

/// A `Consistency` as the report names it.
pub(crate) fn consistency_name(c: Consistency) -> &'static str {
    match c {
        Consistency::Consistent => "consistent",
        Consistency::NoCrossCheck => "no_cross_check",
    }
}

impl From<ShardParamsFault> for ShardFault {
    fn from(f: ShardParamsFault) -> Self {
        ShardFault::Params(f.to_string())
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::ChaCha20Rng;
    use wardens_crypto::UserSigningKey;
    use wardens_protocol::group::{
        GroupCommon, RULE_DISTRICT, ShardEntry, manifest_digest, sign_amend, sign_manifest,
        state_code,
    };

    use super::*;

    fn rng() -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(9)
    }

    fn manifest(first: u8) -> GroupManifest {
        let mut m = GroupManifest {
            group_id: [0; 32],
            group_nonce: [1; 32],
            organizer_pk: UserSigningKey::from_seed(&[7; 32])
                .public_key()
                .as_bytes()
                .to_vec(),
            start: 10,
            end: 20,
            rule: RULE_DISTRICT,
            common: GroupCommon {
                nu: 3,
                theta: 2,
                quorum_q: 2,
                num_fields: 2,
                max_value: 1,
                flags: wardens_protocol::params::FLAG_VERIFIED,
                committee: vec![[1; 32], [2; 32], [3; 32]],
                policy: vec![1],
            },
            shards: (0..2u8)
                .map(|i| ShardEntry {
                    census_root: [i; 32],
                    size: 1_000,
                    election_id: [first + i; 32],
                    params_digest: [0; 32],
                    urls: vec!["https://a.example".into()],
                })
                .collect(),
        };
        m.group_id = m.compute_group_id();
        m
    }

    fn signed(m: &GroupManifest) -> SignedGroupObject {
        sign_manifest(m, &UserSigningKey::from_seed(&[7; 32]), &mut rng()).unwrap()
    }

    fn amend(m: &GroupManifest, attempt: u16, prev: u8, new: u8) -> GroupAmend {
        GroupAmend {
            group_id: m.group_id,
            manifest_digest: manifest_digest(&m.canonical()),
            index: 1,
            attempt,
            prev_election_id: [prev; 32],
            prev_state: state_code(ElectionState::Failed(FailReason::TallyTimeout)),
            cause: AmendCause::Failed,
            election_id: [new; 32],
            params_digest: [0; 32],
            urls: vec!["https://a.example".into()],
        }
    }

    fn obj(kind: GroupKind, object: SignedGroupObject) -> GroupObject {
        GroupObject { kind, object }
    }

    #[test]
    fn the_pinned_manifest_is_chosen_among_those_a_hub_serves() {
        let (a, b) = (manifest(0x10), manifest(0x20));
        assert_eq!(a.group_id, b.group_id, "same roll");
        let (sa, sb) = (signed(&a), signed(&b));
        let am = amend(&b, 1, 0x21, 0x31);
        let objects = vec![
            obj(GroupKind::Manifest, sa.clone()),
            obj(GroupKind::Manifest, sb.clone()),
            obj(
                GroupKind::Amend,
                sign_amend(&am, &UserSigningKey::from_seed(&[7; 32]), &mut rng()).unwrap(),
            ),
        ];
        let db = manifest_digest(&sb.bytes);
        let v = open_group_objects(&objects, &b.group_id, &db, UrlPolicy::default()).unwrap();
        assert_eq!((v.manifest, v.digest), (b.clone(), db));
        assert_eq!(v.amendments, vec![am]);
        // The amendment of `b` is not one of `a`.
        let da = manifest_digest(&sa.bytes);
        let v = open_group_objects(&objects, &a.group_id, &da, UrlPolicy::default()).unwrap();
        assert!(v.amendments.is_empty());
        assert!(matches!(
            open_group_objects(&objects, &a.group_id, &[0; 32], UrlPolicy::default()),
            Err(GroupCheckError::NotServed)
        ));
        assert!(matches!(
            open_group_objects(&objects, &[5; 32], &da, UrlPolicy::default()),
            Err(GroupCheckError::ManifestMismatch)
        ));
    }

    #[test]
    fn the_current_attempt_follows_the_chain_and_stops_at_a_fork() {
        let m = manifest(0x10);
        let view = |amendments| GroupView {
            signed: signed(&m),
            digest: manifest_digest(&m.canonical()),
            manifest: m.clone(),
            amendments,
        };
        let at = |v: &GroupView, i| current_attempt(v, i).map(|a| (a.election_id[0], a.attempt));
        assert_eq!(at(&view(vec![]), 1), Some((0x11, 0)));
        let chain = view(vec![amend(&m, 2, 0x31, 0x32), amend(&m, 1, 0x11, 0x31)]);
        assert_eq!(at(&chain, 1), Some((0x32, 2)));
        assert_eq!(at(&chain, 0), Some((0x10, 0)), "other shards keep theirs");
        let fork = view(vec![amend(&m, 1, 0x11, 0x31), amend(&m, 1, 0x11, 0x41)]);
        assert_eq!(at(&fork, 1), None);
        let off = view(vec![amend(&m, 1, 0x99, 0x31)]);
        assert_eq!(at(&off, 1), None, "an amendment of another election");
        assert_eq!(
            shard_for(&m, &[0; 32]),
            None,
            "district: the link names the shard"
        );
    }

    #[test]
    fn a_rerun_cause_must_fit_what_the_replaced_election_shows() {
        let m = manifest(0x10);
        let a = amend(&m, 1, 0x11, 0x31);
        // The replaced hub's view: its state, whether it holds the manifest, an early close
        // seen, and whether it holds the amendment.
        let seen = |state, has_manifest, closed_early, holds_amend| Seen {
            state,
            has_manifest,
            closed_early,
            holds_amend,
        };
        let tally_timeout = Some(ElectionState::Failed(FailReason::TallyTimeout));
        let (finished, ready) = (Some(ElectionState::Finished), Some(ElectionState::Ready));
        assert!(cause_fits(&a, Some(&seen(tally_timeout, true, false, true))).is_ok());
        assert!(
            cause_fits(&a, Some(&seen(tally_timeout, true, false, false))).is_err(),
            "not held"
        );
        assert!(cause_fits(&a, Some(&seen(finished, true, false, true))).is_err());
        assert!(
            cause_fits(&a, Some(&seen(None, true, false, true))).is_err(),
            "not proven"
        );
        assert!(cause_fits(&a, None).is_err(), "unreachable");
        let mut nm = a.clone();
        nm.cause = AmendCause::NoManifest;
        assert!(cause_fits(&nm, Some(&seen(ready, false, false, true))).is_ok());
        assert!(cause_fits(&nm, Some(&seen(ready, true, false, true))).is_err());
        assert!(cause_fits(&nm, None).is_err(), "unreachable");
        let mut un = a.clone();
        un.cause = AmendCause::Unavailable;
        assert!(cause_fits(&un, None).is_ok());
        assert!(cause_fits(&un, Some(&seen(finished, false, false, false))).is_err());
        assert!(cause_fits(&un, Some(&seen(ready, true, false, false))).is_ok());
        // Ruling R17: closed early needs evidence, and a shard that finished with its manifest
        // is never replaced, whatever the cause and the evidence.
        let mut early = a;
        early.cause = AmendCause::ClosedEarly;
        let closing = Some(ElectionState::Closing);
        assert!(cause_fits(&early, Some(&seen(closing, true, true, true))).is_ok());
        assert!(
            cause_fits(&early, Some(&seen(closing, true, false, true))).is_err(),
            "no evidence"
        );
        assert!(cause_fits(&early, Some(&seen(finished, true, true, true))).is_err());
        assert!(cause_fits(&early, Some(&seen(finished, true, false, true))).is_err());
    }

    /// Every attempt's fields are summed, so a rerun with another mode is `Invalid(Policy)`;
    /// only an original attempt must keep the weight bound.
    #[test]
    fn every_attempt_keeps_the_groups_mode() {
        let mut params = ElectionParams {
            version: wardens_protocol::params::PARAMS_VERSION,
            election_id: [1; 32],
            organizer_nonce: [2; 32],
            nu: 3,
            theta: 2,
            quorum_q: 2,
            num_fields: 2,
            max_value: 1,
            start: 10,
            end: 20,
            flags: wardens_protocol::params::FLAG_VERIFIED,
            organizer_pk: Vec::new(),
            eligibility: wardens_protocol::params::Eligibility::Census {
                root: [0; 32],
                size: 1_000,
            },
            ballot_rules: [0; 32],
            committee: Vec::new(),
        };
        let policy = wardens_ballot::testing::test_policy(&mut params);
        let mut m = manifest(0x10);
        m.common.policy = group_rules(&policy.mode, policy.max_weight).unwrap();
        assert_eq!(policy_fits(&m, &policy, true), Ok(()));
        assert_eq!(policy_fits(&m, &policy, false), Ok(()));
        m.common.policy = group_rules(&policy.mode, policy.max_weight - 1).unwrap();
        assert!(matches!(
            policy_fits(&m, &policy, true),
            Err(ShardFault::Policy(_))
        ));
        assert_eq!(
            policy_fits(&m, &policy, false),
            Ok(()),
            "a rerun's own bound"
        );
        let mut other = policy.mode;
        other.max_value_sum = 1;
        m.common.policy = group_rules(&other, policy.max_weight).unwrap();
        for original in [true, false] {
            assert!(matches!(
                policy_fits(&m, &policy, original),
                Err(ShardFault::Policy(_))
            ));
        }
        assert_eq!(group_mode(&m.common.policy), Some(other));
        assert_eq!(group_mode(&[1]), None);
    }

    #[test]
    fn observations_read_and_write_hex_ids() {
        let o = Observation {
            index: 2,
            election_id: [0xab; 32],
            at: 5,
            what: "closing or later".into(),
        };
        let text = serde_json::to_string(&o).unwrap();
        assert!(text.contains(&"ab".repeat(32)), "{text}");
        assert_eq!(serde_json::from_str::<Observation>(&text).unwrap(), o);
    }
}
