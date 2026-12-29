//! The organizer's side of a group (SPEC.md "Election groups"): split a frozen roll, create the
//! shards with their v4 descriptions, sign and post the manifest; rerun a shard; sign the
//! result; and the watcher that records early closes.
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rand_core::CryptoRng;
use wardens_ballot::packing::wardens_shape;
use wardens_crypto::os_rng;
use wardens_protocol::group::{
    AmendCause, GroupAmend, GroupCommon, GroupManifest, ShardEntry, SignedGroupObject, UrlPolicy,
    sign_amend, sign_manifest, sign_result,
};
use wardens_protocol::params::{
    CensusEntry, ElectionParams, FLAG_ALLOW_THETA_ONE, FLAG_VERIFIED, TrustedWardens, census_root,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::GroupPost;
use wardens_protocol::{Digest, ElectionId};

use super::{GroupView, HubDirectory, Observation, current_attempt, group_rules};
use crate::error::SdkError;
use crate::flow::{ElectionSpec, census_eligibility, sorted_census};
use crate::metadata::{GroupRef, MetadataDraft, build_metadata};
use crate::organizer::Organizer;

/// Under the hash rule, `census` split into `shards` lists by `shard_of`, each sorted. Draw
/// `nonce` after the roll is frozen.
pub fn split_by_hash(
    organizer_pk: &[u8],
    nonce: &[u8; 32],
    census: Vec<CensusEntry>,
    shards: u16,
) -> Vec<Vec<CensusEntry>> {
    let mut out = vec![Vec::new(); usize::from(shards.max(1))];
    for e in census {
        let i = wardens_protocol::group::shard_of(organizer_pk, nonce, &e.voter_id, shards);
        if let Some(v) = out.get_mut(usize::from(i)) {
            v.push(e);
        }
    }
    for v in &mut out {
        v.sort_unstable();
    }
    out
}

/// What every shard of a new group shares.
#[derive(Clone, Debug)]
pub struct GroupSpec {
    pub rule: u8,
    pub nonce: [u8; 32],
    /// The params every shard takes; `committee` is required, `start` and `end` are the
    /// group's, `organizer_nonce` is ignored (each description gives its own).
    pub election: ElectionSpec,
    /// The description each shard gets, with its group added.
    pub draft: MetadataDraft,
}

/// One shard to create: its census and the URLs of its hub.
#[derive(Clone, Debug)]
pub struct ShardPlan {
    pub census: Vec<CensusEntry>,
    pub urls: Vec<String>,
}

/// A created and published group.
#[derive(Clone, Debug)]
pub struct CreatedGroup {
    pub manifest: GroupManifest,
    pub signed: SignedGroupObject,
    pub digest: Digest,
    pub elections: Vec<ElectionParams>,
}

impl CreatedGroup {
    pub fn view(&self) -> GroupView {
        GroupView {
            manifest: self.manifest.clone(),
            signed: self.signed.clone(),
            digest: self.digest,
            amendments: Vec::new(),
        }
    }
}

/// The params every shard shares. The packing follows each shard's voter cap, so every census
/// size must give the same lane count and maximum.
fn common_of(spec: &GroupSpec, sizes: &[u32]) -> Result<GroupCommon, SdkError> {
    let e = &spec.election;
    let committee = e
        .committee
        .clone()
        .ok_or(SdkError::InvalidInput("a group needs a fixed committee"))?;
    let mut flags = FLAG_VERIFIED;
    if e.allow_theta_one {
        flags |= FLAG_ALLOW_THETA_ONE;
    }
    let mut shapes = sizes
        .iter()
        .map(|&n| wardens_shape(&e.mode, e.max_weight, n));
    let shape = shapes
        .next()
        .ok_or(SdkError::InvalidInput("a group needs at least one shard"))??;
    for s in shapes {
        if s? != shape {
            return Err(SdkError::InvalidInput(
                "shard census sizes give different packings: the common params differ",
            ));
        }
    }
    Ok(GroupCommon {
        nu: e.nu,
        theta: e.theta,
        quorum_q: e.quorum_q,
        num_fields: shape.0,
        max_value: shape.1,
        flags,
        committee,
        policy: group_rules(&e.mode, e.max_weight)?,
    })
}

/// `organizers[i]` creates shard `i` on its hub: the group id from the roll, then each shard
/// with its v4 description, then the signed manifest posted to every shard. Call it well
/// before `start`: a hub refuses the manifest from then on.
pub async fn create_group(
    organizers: &[&Organizer],
    spec: &GroupSpec,
    shards: Vec<ShardPlan>,
    trusted: &TrustedWardens,
) -> Result<CreatedGroup, SdkError> {
    create_group_with(organizers, spec, shards, trusted, &mut os_rng()).await
}

/// [`create_group`] with the caller's RNG for the description salts.
pub async fn create_group_with<R: CryptoRng + ?Sized>(
    organizers: &[&Organizer],
    spec: &GroupSpec,
    shards: Vec<ShardPlan>,
    trusted: &TrustedWardens,
    rng: &mut R,
) -> Result<CreatedGroup, SdkError> {
    let first = organizers
        .first()
        .ok_or(SdkError::InvalidInput("a group needs at least one shard"))?;
    if organizers.len() != shards.len() {
        return Err(SdkError::InvalidInput("one organizer client per shard"));
    }
    let organizer_pk = first.signing_key().public_key().as_bytes().to_vec();
    let mut censuses = Vec::with_capacity(shards.len());
    let mut entries = Vec::with_capacity(shards.len());
    for s in &shards {
        let census = sorted_census(s.census.clone())?;
        entries.push(ShardEntry {
            census_root: census_root(&census)?,
            size: u32::try_from(census.len())
                .map_err(|_| SdkError::InvalidInput("census too large"))?,
            election_id: [0; 32],
            params_digest: [0; 32],
            urls: s.urls.clone(),
        });
        censuses.push(census);
    }
    let sizes: Vec<u32> = entries.iter().map(|e| e.size).collect();
    let mut manifest = GroupManifest {
        group_id: [0; 32],
        group_nonce: spec.nonce,
        organizer_pk,
        start: spec.election.start,
        end: spec.election.end,
        rule: spec.rule,
        common: common_of(spec, &sizes)?,
        shards: entries,
    };
    manifest.group_id = manifest.compute_group_id();
    let count = manifest.shard_count();
    let mut elections = Vec::with_capacity(shards.len());
    for (i, ((org, census), entry)) in organizers
        .iter()
        .zip(censuses)
        .zip(manifest.shards.iter_mut())
        .enumerate()
    {
        let index = u16::try_from(i).map_err(|_| SdkError::InvalidInput("too many shards"))?;
        let group = GroupRef {
            id: hex::encode(manifest.group_id),
            shard: index,
            shards: count,
            attempt: 0,
        };
        let params = create_shard(org, spec, group, census, trusted, rng).await?;
        entry.election_id = params.election_id;
        entry.params_digest = params.digest();
        elections.push(params);
    }
    let signed = sign_manifest(&manifest, first.signing_key(), rng)?;
    let digest = wardens_protocol::group::manifest_digest(&signed.bytes);
    for (org, p) in organizers.iter().zip(&elections) {
        org.client()
            .post_group(&p.election_id, &GroupPost::Manifest(signed.clone()))
            .await?;
    }
    Ok(CreatedGroup {
        manifest,
        signed,
        digest,
        elections,
    })
}

/// One shard election with its v4 description, created and described on `org`'s hub.
async fn create_shard<R: CryptoRng + ?Sized>(
    org: &Organizer,
    spec: &GroupSpec,
    group: GroupRef,
    census: Vec<CensusEntry>,
    trusted: &TrustedWardens,
    rng: &mut R,
) -> Result<ElectionParams, SdkError> {
    let mut draft = spec.draft.clone();
    draft.group = Some(group);
    let built =
        build_metadata(draft, rng).map_err(|_| SdkError::InvalidInput("shard description"))?;
    // A description its election's mode does not enforce would read as absent everywhere.
    if built.mode != spec.election.mode {
        return Err(SdkError::InvalidInput(
            "the shard description's layout is not the group's ballot mode",
        ));
    }
    let mut election = spec.election.clone();
    election.organizer_nonce = Some(built.nonce);
    let policy = org
        .prepare(election, census_eligibility(&census)?, trusted)
        .await?;
    org.submit(&policy, census).await?;
    org.client()
        .post_metadata(&policy.wardens.election_id, built.bytes)
        .await?;
    Ok(policy.wardens)
}

/// Reruns shard `index` of `group` (SPEC.md "Election groups"): a new election on `org`'s hub
/// over `census` (the shard's) in `window`, then the amendment posted to it and, best effort,
/// to the replaced election's hub `old` (it may be down: cause `Unavailable`).
#[allow(clippy::too_many_arguments)]
pub async fn amend_shard(
    org: &Organizer,
    old: Option<&Organizer>,
    group: &GroupView,
    index: u16,
    (cause, prev_state): (AmendCause, Option<ElectionState>),
    spec: &GroupSpec,
    census: Vec<CensusEntry>,
    window: (u64, u64),
    urls: Vec<String>,
    trusted: &TrustedWardens,
) -> Result<(ElectionParams, SignedGroupObject), SdkError> {
    let prev = current_attempt(group, index)
        .ok_or(SdkError::InvalidInput("the shard's amendments fork"))?;
    let attempt = prev
        .attempt
        .checked_add(1)
        .ok_or(SdkError::InvalidInput("too many attempts"))?;
    let mut rerun = spec.clone();
    (rerun.election.start, rerun.election.end) = window;
    let mut rng = os_rng();
    let gref = GroupRef {
        id: hex::encode(group.manifest.group_id),
        shard: index,
        shards: group.manifest.shard_count(),
        attempt,
    };
    let census = sorted_census(census)?;
    let params = create_shard(org, &rerun, gref, census, trusted, &mut rng).await?;
    let amend = GroupAmend {
        group_id: group.manifest.group_id,
        manifest_digest: group.digest,
        index,
        attempt,
        prev_election_id: prev.election_id,
        prev_state: prev_state.map_or(0, wardens_protocol::group::state_code),
        cause,
        election_id: params.election_id,
        params_digest: params.digest(),
        urls,
    };
    let signed = sign_amend(&amend, org.signing_key(), &mut rng)?;
    let post = GroupPost::Amend {
        manifest: group.signed.clone(),
        amend: signed.clone(),
    };
    org.client().post_group(&params.election_id, &post).await?;
    if let Some(old) = old {
        // The replaced election's hub may be the cause of the rerun.
        let _ = old.client().post_group(&prev.election_id, &post).await;
    }
    Ok((params, signed))
}

/// Signs `transcript` (a complete outcome's) and posts it under every listed election, best
/// effort; returns the signed object.
pub async fn post_result(
    org: &Organizer,
    group: &GroupView,
    transcript: &Digest,
    hubs: &dyn HubDirectory,
) -> Result<SignedGroupObject, SdkError> {
    let signed = sign_result(
        &group.manifest,
        &group.digest,
        transcript,
        org.signing_key(),
        &mut os_rng(),
    )?;
    let post = GroupPost::Result {
        manifest: group.signed.clone(),
        result: signed.clone(),
    };
    for s in &group.manifest.shards {
        for url in &s.urls {
            if let Ok(c) = hubs.client(url)
                && c.post_group(&s.election_id, &post).await.is_ok()
            {
                break;
            }
        }
    }
    Ok(signed)
}

/// How [`watch_group`] polls.
#[derive(Clone, Copy, Debug)]
pub struct WatchOptions {
    pub interval: Duration,
    pub urls: UrlPolicy,
    /// Stop after this many rounds (tests); `None`: until every election is past.
    pub rounds: Option<u32>,
}

impl Default for WatchOptions {
    fn default() -> Self {
        WatchOptions {
            interval: Duration::from_secs(30),
            urls: UrlPolicy::default(),
            rounds: None,
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Polls every shard's current election, reruns included, each until its own `end − 60 s`,
/// reading the amendments again every round; records once each an amendment seen, and a shard
/// closing or later or serving a final manifest, a result or partials before then.
pub async fn watch_group(
    hubs: &dyn HubDirectory,
    group: &GroupView,
    opts: WatchOptions,
    mut on: impl FnMut(&Observation),
) -> Vec<Observation> {
    let mut seen: Vec<Observation> = Vec::new();
    let mut record =
        |index: u16, election_id: ElectionId, what: &str, seen: &mut Vec<Observation>| {
            if seen
                .iter()
                .any(|o| o.index == index && o.election_id == election_id && o.what == what)
            {
                return;
            }
            let o = Observation {
                index,
                election_id,
                at: unix_now(),
                what: what.to_string(),
            };
            on(&o);
            seen.push(o);
        };
    let mut view = group.clone();
    let slack = wardens_protocol::group::EARLY_CLOSE_SLACK;
    for round in 1u32.. {
        let read_opts = super::GroupOptions {
            urls: opts.urls,
            shard_deadline: opts.interval.max(Duration::from_secs(10)),
            ..super::GroupOptions::default()
        };
        let read = super::collect_amendments(hubs, &view.manifest, &view.digest, read_opts).await;
        for a in read.found {
            if !view.amendments.contains(&a) {
                let what = format!("amendment seen: attempt {}", a.attempt);
                record(a.index, a.election_id, &what, &mut seen);
                view.amendments.push(a);
            }
        }
        let now = unix_now();
        let mut watching = false;
        for index in 0..view.manifest.shard_count() {
            let Some(cur) = current_attempt(&view, index) else {
                continue;
            };
            // Until its own end is read, an election is watched to the group's end.
            let mut early_at = view.manifest.end.saturating_sub(slack);
            for url in &cur.urls {
                let Ok(c) = hubs.client(url) else {
                    continue;
                };
                let Ok(info) = c.election(&cur.election_id).await else {
                    continue;
                };
                early_at = info.params.end.saturating_sub(slack);
                if now >= early_at {
                    break;
                }
                if matches!(
                    info.state,
                    ElectionState::Closing | ElectionState::Tallying | ElectionState::Finished
                ) {
                    record(index, cur.election_id, "closing or later", &mut seen);
                }
                if let Ok(Some(_)) = c.manifest(&cur.election_id).await {
                    record(index, cur.election_id, "final manifest served", &mut seen);
                }
                if let Ok(r) = c.result(&cur.election_id).await
                    && (r.result.is_some() || !r.partials.is_empty())
                {
                    record(
                        index,
                        cur.election_id,
                        "result or partials served",
                        &mut seen,
                    );
                }
                break;
            }
            watching |= now < early_at;
        }
        if !watching || opts.rounds.is_some_and(|r| round >= r) {
            break;
        }
        tokio::time::sleep(opts.interval).await;
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_split_puts_each_voter_in_its_shard_once() {
        let pk = [3u8; 1952];
        let nonce = [4; 32];
        let census: Vec<CensusEntry> = (0..500u32)
            .map(|i| {
                let mut id = [0; 32];
                id[..4].copy_from_slice(&i.to_le_bytes());
                CensusEntry::unit(id)
            })
            .collect();
        let parts = split_by_hash(&pk, &nonce, census.clone(), 3);
        assert_eq!(parts.iter().map(Vec::len).sum::<usize>(), 500);
        for (i, p) in parts.iter().enumerate() {
            assert!(p.windows(2).all(|w| w[0] < w[1]));
            assert!(p.iter().all(|e| {
                usize::from(wardens_protocol::group::shard_of(
                    &pk,
                    &nonce,
                    &e.voter_id,
                    3,
                )) == i
            }));
        }
    }
}
