//! From each shard's result to the group's status, totals, warnings and transcript
//! (SPEC.md "Verification of a group"): pure, so every rule is tested without a hub.
use wardens_protocol::group::{
    AmendCause, CoveredShard, GroupManifest, MIN_SHARD_VOTERS, RULE_HASH, ShardCode, ShardRecord,
    group_transcript, state_code,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::Consistency;
use wardens_protocol::{Digest, ElectionId};

use super::{
    Gap, GroupOutcome, GroupStatus, GroupWarning, NotCovered, Rerun, ShardOutcome, consistency_name,
};

/// What a covered shard proved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Covered {
    pub log_head: Digest,
    pub manifest_head: Digest,
    pub counted_digest: Digest,
    pub tally: Vec<u64>,
    pub consistency: Consistency,
    pub verified: bool,
}

/// One shard after its checks: covered when `covered` is set and `reason` is not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardResult {
    pub index: u16,
    pub election_id: ElectionId,
    pub attempt: u16,
    /// The shard's census size, from the manifest.
    pub size: u32,
    pub state: Option<ElectionState>,
    pub reason: Option<Gap>,
    pub covered: Option<Covered>,
    /// Logged packages, distinct voters, counted ballots, longest gap (s).
    pub counts: [u64; 4],
    /// Every replaced election in order, its state as served and the cause of its rerun.
    pub history: Vec<(ElectionId, Option<ElectionState>, AmendCause)>,
    pub url: Option<String>,
    pub tried: Vec<(String, String)>,
    /// Transcripts the organizer signed, as this shard's hub serves them.
    pub signed: Vec<Digest>,
    /// District rule: the census's 8-byte voter id prefixes, sorted.
    pub prefixes: Vec<u64>,
    note: Option<String>,
}

impl ShardResult {
    pub fn uncovered(index: u16, election_id: ElectionId, attempt: u16, gap: Gap) -> ShardResult {
        ShardResult {
            index,
            election_id,
            attempt,
            size: 0,
            state: None,
            reason: Some(gap),
            covered: None,
            counts: [0; 4],
            history: Vec::new(),
            url: None,
            tried: Vec::new(),
            signed: Vec::new(),
            prefixes: Vec::new(),
            note: None,
        }
    }

    /// The same result with a reason for the report (a fetch error).
    pub fn because(mut self, why: String) -> ShardResult {
        self.note = Some(why);
        self
    }

    pub fn is_covered(&self) -> bool {
        self.reason.is_none() && self.covered.is_some()
    }

    /// One line for `ShardOutcome::tried`.
    pub fn summary(&self) -> String {
        let what = match &self.reason {
            None if self.covered.is_some() => "covered".to_string(),
            None => "unfinished".to_string(),
            Some(g) => format!("{g:?}"),
        };
        match &self.note {
            Some(n) => format!("{what}: {n}"),
            None => what,
        }
    }

    fn code(&self) -> ShardCode {
        match (&self.reason, &self.covered) {
            (None, Some(_)) => ShardCode::Covered,
            (None, None) => ShardCode::Unfinished,
            (Some(g), _) => g.code(),
        }
    }

    fn record(&self) -> ShardRecord {
        let code = self.code();
        let mut attempts: Vec<(ElectionId, u8)> = self
            .history
            .iter()
            .map(|(id, s, _)| (*id, s.map_or(0, state_code)))
            .collect();
        attempts.push((self.election_id, self.state.map_or(0, state_code)));
        ShardRecord {
            code,
            attempts,
            covered: self
                .covered
                .as_ref()
                .filter(|_| code == ShardCode::Covered)
                .map(|c| CoveredShard {
                    log_head: c.log_head,
                    manifest_head: c.manifest_head,
                    counted_digest: c.counted_digest,
                    tally: c.tally.clone(),
                }),
        }
    }

    fn rerun(&self) -> Option<Rerun> {
        if self.history.is_empty() {
            return None;
        }
        let name = |s: &Option<ElectionState>| s.map(|s| s.as_db_str().to_string());
        let mut attempts: Vec<(String, Option<String>)> = self
            .history
            .iter()
            .map(|(id, s, _)| (hex::encode(id), name(s)))
            .collect();
        attempts.push((hex::encode(self.election_id), name(&self.state)));
        Some(Rerun {
            index: self.index,
            attempts,
            causes: self
                .history
                .iter()
                .map(|(_, _, c)| format!("{c:?}"))
                .collect(),
        })
    }

    fn outcome(&self) -> ShardOutcome {
        let [logged, voters, counted, longest_gap] = self.counts;
        let mut tried = self.tried.clone();
        if tried.is_empty()
            && let Some(n) = &self.note
        {
            tried.push(("".into(), n.clone()));
        }
        ShardOutcome {
            index: self.index,
            election_id: self.election_id,
            attempt: self.attempt,
            code: self.code(),
            state: self.state.map(|s| s.as_db_str().to_string()),
            consistency: self
                .covered
                .as_ref()
                .map(|c| consistency_name(c.consistency).to_string()),
            logged,
            voters,
            counted,
            longest_gap,
            tally: self
                .covered
                .as_ref()
                .map(|c| c.tally.clone())
                .unwrap_or_default(),
            url: self.url.clone(),
            tried,
        }
    }
}

/// `results` (one per shard, in index order) as the group's outcome: covered tallies summed in
/// u128, `Complete` only with every shard covered and every unverified one `Consistent`.
pub fn judge(m: &GroupManifest, digest: Digest, results: Vec<ShardResult>) -> GroupOutcome {
    let nf = usize::from(m.common.num_fields);
    let mut totals = vec![0u128; nf];
    let (mut not_covered, mut voters_not_covered, mut unchecked) = (Vec::new(), 0u64, Vec::new());
    for r in &results {
        match (&r.reason, &r.covered) {
            (None, Some(c)) => {
                for (t, v) in totals.iter_mut().zip(&c.tally) {
                    *t += u128::from(*v);
                }
                if !c.verified && c.consistency != Consistency::Consistent {
                    unchecked.push(r.index);
                }
            }
            (reason, _) => {
                voters_not_covered += u64::from(r.size);
                not_covered.push(NotCovered {
                    index: r.index,
                    election_id: r.election_id,
                    voters: r.size,
                    reason: reason.clone().unwrap_or(Gap::Unfinished),
                });
            }
        }
    }
    let reruns: Vec<Rerun> = results.iter().filter_map(ShardResult::rerun).collect();
    let status = if !not_covered.is_empty() {
        GroupStatus::Incomplete {
            not_covered,
            voters_not_covered,
            reruns,
        }
    } else if !unchecked.is_empty() {
        GroupStatus::CompleteUnchecked {
            no_cross_check: unchecked,
            reruns,
        }
    } else {
        GroupStatus::Complete { reruns }
    };
    let records: Vec<ShardRecord> = results.iter().map(ShardResult::record).collect();
    let transcript = group_transcript(&digest, &records);
    let mut signed: Vec<Digest> = results.iter().flat_map(|r| r.signed.clone()).collect();
    signed.sort_unstable();
    signed.dedup();
    GroupOutcome {
        group_id: m.group_id,
        manifest_digest: digest,
        signable: status.is_complete(),
        status,
        totals,
        warnings: warnings(m, &results),
        transcript_signed: signed.contains(&transcript),
        signed_transcripts: signed.iter().map(hex::encode).collect(),
        unasked: Vec::new(),
        transcript,
        shards: results.iter().map(ShardResult::outcome).collect(),
    }
}

/// `SmallShard` under 1,000 counted ballots; under the hash rule `TurnoutOutlier` for a covered
/// shard whose turnout is more than 6σ (binomial) from the median of the covered shards', so
/// one outlier does not move the reference of the others.
fn warnings(m: &GroupManifest, results: &[ShardResult]) -> Vec<GroupWarning> {
    let covered: Vec<&ShardResult> = results
        .iter()
        .filter(|r| r.is_covered() && r.size > 0)
        .collect();
    let mut out: Vec<GroupWarning> = results
        .iter()
        .filter(|r| !r.history.is_empty())
        .map(|r| GroupWarning::Amended(r.index))
        .collect();
    out.extend(
        covered
            .iter()
            .filter(|r| r.counts[2] < u64::from(MIN_SHARD_VOTERS))
            .map(|r| GroupWarning::SmallShard(r.index)),
    );
    if m.rule != RULE_HASH || covered.len() < 2 {
        return out;
    }
    let turnout = |r: &ShardResult| r.counts[1] as f64 / f64::from(r.size);
    let mut all: Vec<f64> = covered.iter().map(|r| turnout(r)).collect();
    all.sort_by(f64::total_cmp);
    let mid = all.len() / 2;
    let p = match (all.get(mid.wrapping_sub(1)), all.get(mid)) {
        (Some(a), Some(b)) if all.len().is_multiple_of(2) => (a + b) / 2.0,
        (_, Some(b)) => *b,
        _ => return out,
    };
    for r in &covered {
        let sigma = (p * (1.0 - p) / f64::from(r.size)).sqrt();
        if (turnout(r) - p).abs() > 6.0 * sigma.max(f64::EPSILON) {
            out.push(GroupWarning::TurnoutOutlier(r.index));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use wardens_crypto::UserSigningKey;
    use wardens_protocol::group::{GroupCommon, RULE_DISTRICT, ShardEntry};
    use wardens_protocol::state::FailReason;

    use super::super::ShardFault;
    use super::*;

    fn manifest(rule: u8, sizes: &[u32]) -> GroupManifest {
        let mut m = GroupManifest {
            group_id: [0; 32],
            group_nonce: [1; 32],
            organizer_pk: UserSigningKey::from_seed(&[7; 32])
                .public_key()
                .as_bytes()
                .to_vec(),
            start: 10,
            end: 20,
            rule,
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
            shards: sizes
                .iter()
                .enumerate()
                .map(|(i, &size)| ShardEntry {
                    census_root: [i as u8; 32],
                    size,
                    election_id: [0x10 + i as u8; 32],
                    params_digest: [0; 32],
                    urls: vec!["https://h.example".into()],
                })
                .collect(),
        };
        m.group_id = m.compute_group_id();
        m
    }

    fn covered(index: u16, size: u32, tally: Vec<u64>, voters: u64, c: Consistency) -> ShardResult {
        let mut r = ShardResult::uncovered(index, [0x10 + index as u8; 32], 0, Gap::Unfinished);
        r.reason = None;
        r.size = size;
        r.state = Some(ElectionState::Finished);
        r.counts = [voters, voters, voters, 1];
        r.covered = Some(Covered {
            log_head: [4; 32],
            manifest_head: [5; 32],
            counted_digest: [6; 32],
            tally,
            consistency: c,
            verified: false,
        });
        r
    }

    #[test]
    fn every_shard_consistent_is_complete_with_the_sum() {
        let m = manifest(RULE_DISTRICT, &[1_000, 2_000]);
        let rs = vec![
            covered(0, 1_000, vec![3, 4], 1_000, Consistency::Consistent),
            covered(1, 2_000, vec![u64::MAX, 1], 2_000, Consistency::Consistent),
        ];
        let o = judge(&m, [9; 32], rs);
        assert_eq!(o.status, GroupStatus::Complete { reruns: vec![] });
        assert_eq!(o.totals, vec![3 + u128::from(u64::MAX), 5]);
        assert!(o.signable && !o.transcript_signed);
        assert!(o.warnings.is_empty());
    }

    #[test]
    fn a_no_cross_check_shard_is_complete_unchecked() {
        let m = manifest(RULE_DISTRICT, &[1_000, 1_000]);
        let rs = vec![
            covered(0, 1_000, vec![1, 0], 1_000, Consistency::Consistent),
            covered(1, 1_000, vec![0, 1], 1_000, Consistency::NoCrossCheck),
        ];
        let o = judge(&m, [9; 32], rs);
        assert_eq!(
            o.status,
            GroupStatus::CompleteUnchecked {
                no_cross_check: vec![1],
                reruns: vec![]
            }
        );
        assert!(o.signable);
    }

    #[test]
    fn uncovered_shards_make_it_incomplete_with_their_voters_and_a_partial_sum() {
        let m = manifest(RULE_DISTRICT, &[1_000, 1_500, 1_200]);
        let mut early = covered(2, 1_200, vec![5, 5], 1_000, Consistency::Consistent);
        early.reason = Some(Gap::ClosedEarly);
        let failed = {
            let mut r = ShardResult::uncovered(
                1,
                [0x11; 32],
                0,
                Gap::Failed("failed_tally_timeout".into()),
            );
            r.size = 1_500;
            r.state = Some(ElectionState::Failed(FailReason::TallyTimeout));
            r
        };
        let rs = vec![
            covered(0, 1_000, vec![1, 2], 1_000, Consistency::Consistent),
            failed,
            early,
        ];
        let o = judge(&m, [9; 32], rs);
        let GroupStatus::Incomplete {
            not_covered,
            voters_not_covered,
            ..
        } = &o.status
        else {
            panic!("{:?}", o.status)
        };
        assert_eq!(*voters_not_covered, 2_700);
        assert_eq!(
            not_covered
                .iter()
                .map(|n| (n.index, n.reason.clone()))
                .collect::<Vec<_>>(),
            [
                (1, Gap::Failed("failed_tally_timeout".into())),
                (2, Gap::ClosedEarly)
            ]
        );
        assert_eq!(o.totals, vec![1, 2], "the covered shard only");
        assert!(!o.signable);
        assert_eq!(o.shards[2].code, ShardCode::ClosedEarly);
    }

    #[test]
    fn a_rerun_is_reported_and_hashed_with_every_attempt() {
        let m = manifest(RULE_DISTRICT, &[1_000, 1_000]);
        let mut rerun = covered(1, 1_000, vec![0, 1], 1_000, Consistency::Consistent);
        rerun.attempt = 1;
        rerun.election_id = [0x42; 32];
        let plain = vec![
            covered(0, 1_000, vec![1, 0], 1_000, Consistency::Consistent),
            rerun.clone(),
        ];
        rerun.history = vec![(
            [0x11; 32],
            Some(ElectionState::Failed(FailReason::TallyTimeout)),
            AmendCause::Failed,
        )];
        let with = vec![plain[0].clone(), rerun];
        let (a, b) = (judge(&m, [9; 32], plain), judge(&m, [9; 32], with));
        let GroupStatus::Complete { reruns } = &b.status else {
            panic!("{:?}", b.status)
        };
        assert_eq!(reruns.len(), 1);
        assert_eq!(reruns[0].index, 1);
        assert_eq!(
            reruns[0].attempts[0].1.as_deref(),
            Some("failed_tally_timeout")
        );
        assert_ne!(
            a.transcript, b.transcript,
            "the failed attempt is in the transcript"
        );
    }

    #[test]
    fn an_invalid_shard_is_reported_and_the_others_summed() {
        let m = manifest(RULE_HASH, &[1_000, 1_000]);
        let mut bad = covered(0, 1_000, vec![9, 9], 1_000, Consistency::Consistent);
        bad.reason = Some(Gap::Invalid(ShardFault::Partition(3)));
        let o = judge(
            &m,
            [9; 32],
            vec![
                bad,
                covered(1, 1_000, vec![1, 1], 1_000, Consistency::Consistent),
            ],
        );
        assert_eq!(o.totals, vec![1, 1]);
        assert_eq!(o.shards[0].code, ShardCode::Invalid);
    }

    #[test]
    fn small_shards_and_turnout_outliers_are_warned() {
        let m = manifest(RULE_HASH, &[10_000, 10_000, 10_000, 10_000]);
        let rs = vec![
            covered(0, 10_000, vec![1, 1], 5_000, Consistency::Consistent),
            covered(1, 10_000, vec![1, 1], 5_050, Consistency::Consistent),
            covered(2, 10_000, vec![1, 1], 4_950, Consistency::Consistent),
            covered(3, 10_000, vec![1, 1], 900, Consistency::Consistent),
        ];
        let o = judge(&m, [9; 32], rs);
        assert_eq!(
            o.warnings,
            [GroupWarning::SmallShard(3), GroupWarning::TurnoutOutlier(3)]
        );
        // The district rule has no turnout expectation.
        let d = manifest(RULE_DISTRICT, &[10_000, 10_000]);
        let o = judge(
            &d,
            [9; 32],
            vec![
                covered(0, 10_000, vec![1, 1], 5_000, Consistency::Consistent),
                covered(1, 10_000, vec![1, 1], 1_000, Consistency::Consistent),
            ],
        );
        assert!(o.warnings.is_empty());
    }

    #[test]
    fn a_signed_transcript_is_matched() {
        let m = manifest(RULE_DISTRICT, &[1_000]);
        let r = covered(0, 1_000, vec![1, 0], 1_000, Consistency::Consistent);
        let t = judge(&m, [9; 32], vec![r.clone()]).transcript;
        let mut r2 = r;
        r2.signed = vec![t, [1; 32]];
        let o = judge(&m, [9; 32], vec![r2]);
        assert!(o.transcript_signed);
        assert_eq!(o.signed_transcripts.len(), 2);
    }
}
