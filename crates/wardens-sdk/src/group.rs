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
use wardens_protocol::complaint::ComplaintVerifier;
use wardens_protocol::group::{
    AmendCause, EARLY_CLOSE_SLACK, GroupAmend, GroupError, GroupManifest, RULE_HASH, ShardCode,
    ShardParamsFault, SignedGroupObject, UrlPolicy, check_shard_params, open_amend, open_manifest,
    open_result, state_of_code,
};
use wardens_protocol::params::{ElectionParams, TrustedWardens};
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

    pub fn allowlist(urls: impl IntoIterator<Item = String>, timeout: Duration) -> Hubs {
        Hubs {
            timeout,
            allow: Some(urls.into_iter().collect()),
        }
    }
}

impl HubDirectory for Hubs {
    fn client(&self, url: &str) -> Result<HubClient, SdkError> {
        if self.allow.as_ref().is_some_and(|a| !a.contains(url)) {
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

/// Turns a shard's ballot policy into the rule bytes of [`wardens_protocol::group::GroupCommon`]
/// (mode and weight bound) after checking it binds `params`; the STARK crates implement it.
pub trait PolicyReader: Sync {
    fn rules(&self, policy: &[u8], params: &ElectionParams) -> Result<Vec<u8>, String>;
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
    /// Verified shards: their complaints, their ballot proofs and their policy.
    pub complaints: Option<&'a dyn ComplaintVerifier>,
    pub validator: Option<&'a dyn BallotValidator>,
    pub policy: Option<&'a dyn PolicyReader>,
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
            policy: None,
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
    /// A verified shard's policy is missing, unreadable or not the group's.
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
    /// Every shard covered, every unverified one `Consistent`.
    Complete { reruns: Vec<Rerun> },
    /// Every shard covered; these unverified ones are `NoCrossCheck`.
    CompleteUnchecked {
        no_cross_check: Vec<u16>,
        reruns: Vec<Rerun>,
    },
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
    /// Per field, over the covered shards (all of them unless `Incomplete`).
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
    let (m, digest) = rt::cpu(|| open_manifest(body, opts.urls))?;
    if digest != *pinned {
        return Err(GroupCheckError::ManifestMismatch);
    }
    let amendments = collect_amendments(hubs, &m, &digest, opts.urls).await;
    let ctx = Ctx {
        hubs,
        m: &m,
        body,
        digest,
        trusted,
        opts,
        amendments: &amendments,
    };
    let mut results: Vec<ShardResult> =
        futures_util::stream::iter((0..m.shard_count()).map(|i| ctx.shard_in_time(i)))
            .buffered(opts.parallel.max(1))
            .collect()
            .await;
    check_overlaps(&ctx, &mut results).await;
    Ok(judge(&m, digest, results))
}

/// Every distinct amendment of the pinned manifest that the listed hubs, and the hubs of the
/// reruns found, serve; unreachable hubs are skipped.
async fn collect_amendments(
    hubs: &dyn HubDirectory,
    m: &GroupManifest,
    digest: &Digest,
    urls: UrlPolicy,
) -> Vec<GroupAmend> {
    let mut todo: Vec<String> = m.shards.iter().flat_map(|s| s.urls.clone()).collect();
    let mut seen = BTreeSet::new();
    let mut found: Vec<GroupAmend> = Vec::new();
    while let Some(url) = todo.pop() {
        if !seen.insert(url.clone()) {
            continue;
        }
        let Ok(client) = hubs.client(&url) else {
            continue;
        };
        let Ok(objects) = client.groups(&m.group_id).await else {
            continue;
        };
        for o in objects.iter().filter(|o| o.kind == GroupKind::Amend) {
            if let Ok(a) = open_amend(&o.object, m, digest, urls)
                && !found.contains(&a)
            {
                todo.extend(a.urls.iter().cloned());
                found.push(a);
            }
        }
    }
    found
}

/// What every shard check shares.
struct Ctx<'a> {
    hubs: &'a dyn HubDirectory,
    m: &'a GroupManifest,
    body: &'a SignedGroupObject,
    digest: Digest,
    trusted: &'a TrustedWardens,
    opts: GroupOptions<'a>,
    amendments: &'a [GroupAmend],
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
        let check = std::pin::pin!(self.shard(index));
        let late = std::pin::pin!(rt::sleep(self.opts.shard_deadline));
        match futures_util::future::select(check, late).await {
            futures_util::future::Either::Left((r, _)) => r,
            futures_util::future::Either::Right(_) => {
                let entry = self.m.shard(index);
                let mut r = ShardResult::uncovered(
                    index,
                    entry.map(|e| e.election_id).unwrap_or_default(),
                    0,
                    Gap::Unavailable,
                );
                r.tried.push(("*".into(), "shard deadline passed".into()));
                r
            }
        }
    }

    /// The chain of attempts, each replaced election checked against its amendment's cause,
    /// then the final election.
    async fn shard(&self, index: u16) -> ShardResult {
        let Some(entry) = self.m.shard(index) else {
            return ShardResult::uncovered(index, [0; 32], 0, Gap::Unavailable);
        };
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
            let seen = self.replaced_state(&cur).await;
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
    /// verifies as one) and whether it holds the manifest; `None` when unreachable.
    async fn replaced_state(&self, t: &Target) -> Option<Seen> {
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
            let has_manifest = client
                .group_objects(&t.election_id)
                .await
                .map(|o| o.iter().any(|x| x.kind == GroupKind::Manifest))
                .unwrap_or(false);
            return Some(Seen {
                state,
                has_manifest,
            });
        }
        None
    }

    fn check_options<'b>(&'b self, params: &'b ElectionParams) -> CheckOptions<'b> {
        CheckOptions {
            complaints: params.verified().then_some(self.opts.complaints).flatten(),
            validator: params.verified().then_some(self.opts.validator).flatten(),
            pinned: Some(params),
            keep_census: true,
            ..CheckOptions::default()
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
        let signed: Vec<Digest> = objects
            .iter()
            .filter(|o| o.kind == GroupKind::Result)
            .filter_map(|o| open_result(&o.object, self.m, &self.digest).ok())
            .collect();
        if let Err(f) = self.description(client, index, t, &params).await {
            return match f {
                Fault::Fetch(e) => gap(Gap::Unavailable).because(e),
                Fault::Shard(f) => invalid(f),
            };
        }
        if let Err(f) = self.policy(client, &params, original).await {
            return match f {
                Fault::Fetch(e) => gap(Gap::Unavailable).because(e),
                Fault::Shard(f) => invalid(f),
            };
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
            Ok(Ok(c)) => self.covered(index, t, c),
        };
        r.signed = signed;
        if (served_early || watched_early) && r.is_covered() {
            r.reason = Some(Gap::ClosedEarly);
        }
        r
    }

    /// A checked election: `Failed(Inconsistent)` is failed; a finished one is covered once
    /// its census fits the hash rule.
    fn covered(&self, index: u16, t: &Target, c: CheckedElection) -> ShardResult {
        let mut r = ShardResult::uncovered(index, t.election_id, t.attempt, Gap::Unfinished);
        r.state = Some(c.outcome.state);
        r.counts = [c.logged, c.voters, c.counted, c.longest_gap];
        if c.outcome.state != ElectionState::Finished {
            r.reason = Some(Gap::Failed(state_name(c.outcome.state)));
            return r;
        }
        let census = c.census.as_deref().unwrap_or_default();
        if self.m.rule == RULE_HASH {
            let (pk, nonce, s) = (
                &self.m.organizer_pk,
                &self.m.group_nonce,
                self.m.shard_count(),
            );
            let wrong = rt::cpu(|| {
                census
                    .iter()
                    .filter(|v| wardens_protocol::group::shard_of(pk, nonce, v, s) != index)
                    .count() as u64
            });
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
        r.reason = None;
        r.covered = Some(judge::Covered {
            log_head: c.log_head,
            manifest_head: c.manifest_head,
            counted_digest: c.counted_digest,
            tally: c.outcome.tally,
            consistency: c.outcome.consistency,
            verified: c.params.verified(),
        });
        r
    }

    /// The stored description is a valid v2 one naming this group, index, `S` and attempt.
    async fn description(
        &self,
        client: &HubClient,
        index: u16,
        t: &Target,
        params: &ElectionParams,
    ) -> Result<(), Fault> {
        let bytes = client
            .metadata(&t.election_id)
            .await
            .map_err(|e| Fault::Fetch(e.to_string()))?
            .ok_or_else(|| Fault::Shard(ShardFault::Description("none stored".into())))?;
        let (doc, _) = validate_metadata(&bytes, params)
            .map_err(|e| Fault::Shard(ShardFault::Description(e.to_string())))?;
        let want = (self.m.group_id, index, self.m.shard_count(), t.attempt);
        if group_of(&doc) != Some(want) {
            return Err(Fault::Shard(ShardFault::Description(
                "it names another group, index, shard count or attempt".into(),
            )));
        }
        Ok(())
    }

    /// A verified shard's policy is the group's (original attempts); a stock shard has none.
    async fn policy(
        &self,
        client: &HubClient,
        params: &ElectionParams,
        original: bool,
    ) -> Result<(), Fault> {
        if !params.verified() {
            return Ok(());
        }
        let shard = |s: &str| Fault::Shard(ShardFault::Policy(s.into()));
        let bytes = client
            .policy(&params.election_id)
            .await
            .map_err(|e| Fault::Fetch(e.to_string()))?
            .ok_or_else(|| shard("no policy served"))?;
        let reader = self.opts.policy.ok_or_else(|| shard("no policy reader"))?;
        let rules = rt::cpu(|| reader.rules(&bytes, params)).map_err(|e| shard(&e))?;
        if original && rules != self.m.common.policy {
            return Err(shard("the ballot mode or weight bound is not the group's"));
        }
        Ok(())
    }
}

enum Fault {
    Fetch(String),
    Shard(ShardFault),
}

/// A replaced election as its hub serves it.
struct Seen {
    state: Option<ElectionState>,
    has_manifest: bool,
}

/// The replaced election as seen (`None`: unreachable) against the amendment's cause: a stated
/// failure must be served (an inconsistency proven), a missing manifest must not be held, and
/// an unavailable election must not be served finished. An early close is the organizer's word.
fn cause_fits(a: &GroupAmend, seen: Option<&Seen>) -> Result<(), String> {
    let stated = state_of_code(a.prev_state);
    match (a.cause, seen) {
        (AmendCause::Failed, Some(s)) if s.state.is_some() && s.state == stated => Ok(()),
        (AmendCause::Failed, _) => {
            Err("the replaced election is not served as the stated failure".into())
        }
        (AmendCause::NoManifest, Some(s)) if s.has_manifest => {
            Err("the replaced election holds the manifest".into())
        }
        (AmendCause::Unavailable, Some(s)) if s.state == Some(ElectionState::Finished) => {
            Err("the replaced election is served and finished".into())
        }
        _ => Ok(()),
    }
}

/// District rule: a voter in two shards makes both `Invalid`. Equal 8-byte prefixes are
/// compared in full on a fresh census download of both shards.
async fn check_overlaps(ctx: &Ctx<'_>, results: &mut [ShardResult]) {
    if ctx.m.rule == RULE_HASH {
        return;
    }
    let mut all: Vec<(u64, u16)> = results
        .iter()
        .filter(|r| r.is_covered())
        .flat_map(|r| r.prefixes.iter().map(move |p| (*p, r.index)))
        .collect();
    all.sort_unstable();
    let mut pairs = BTreeSet::new();
    for w in all.windows(2) {
        if let [(pa, ia), (pb, ib)] = w
            && pa == pb
            && ia != ib
        {
            pairs.insert((*ia.min(ib), *ia.max(ib)));
        }
    }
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

/// Shards `a` and `b` share a voter id (or a census cannot be read again: counted as shared).
async fn census_overlap(ctx: &Ctx<'_>, results: &[ShardResult], a: u16, b: u16) -> bool {
    let mut sets = Vec::new();
    for i in [a, b] {
        let Some(r) = results.iter().find(|r| r.index == i) else {
            return true;
        };
        let Some(url) = r.url.as_ref() else {
            return true;
        };
        let Ok(client) = ctx.hubs.client(url) else {
            return true;
        };
        match client.census(&r.election_id).await {
            Ok(c) => sets.push(c.into_iter().map(|e| e.voter_id).collect::<BTreeSet<_>>()),
            Err(_) => return true,
        }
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
                flags: 0,
                committee: vec![[1; 32], [2; 32], [3; 32]],
                policy: Vec::new(),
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
            urls: vec![format!("https://r{new}.example")],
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
        let seen = |state, has_manifest| Seen {
            state,
            has_manifest,
        };
        let tally_timeout = Some(ElectionState::Failed(FailReason::TallyTimeout));
        assert!(cause_fits(&a, Some(&seen(tally_timeout, true))).is_ok());
        assert!(cause_fits(&a, Some(&seen(Some(ElectionState::Finished), true))).is_err());
        assert!(
            cause_fits(&a, Some(&seen(None, true))).is_err(),
            "not proven"
        );
        assert!(cause_fits(&a, None).is_err(), "unreachable");
        let mut nm = a.clone();
        nm.cause = AmendCause::NoManifest;
        assert!(cause_fits(&nm, Some(&seen(Some(ElectionState::Ready), false))).is_ok());
        assert!(cause_fits(&nm, Some(&seen(Some(ElectionState::Ready), true))).is_err());
        let mut un = a.clone();
        un.cause = AmendCause::Unavailable;
        assert!(cause_fits(&un, None).is_ok());
        assert!(cause_fits(&un, Some(&seen(Some(ElectionState::Finished), true))).is_err());
        let mut early = a;
        early.cause = AmendCause::ClosedEarly;
        assert!(cause_fits(&early, Some(&seen(Some(ElectionState::Finished), true))).is_ok());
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
