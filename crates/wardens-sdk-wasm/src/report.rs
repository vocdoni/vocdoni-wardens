//! The JSON report of a check, built from the SDK's typed results, never parsed from error
//! text. A verdict belongs to the one run that produced it.
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use wardens_protocol::error::TallyError;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally;
use wardens_sdk::{CheckedElection, Phase, Progress, ReceiptStatus, SdkError, VerifyError};

/// The warning of a full check whose ballot proofs were not checked (asked not to, or no policy
/// served): every other check passed, but the ballots' validity rests on the wardens.
pub const BALLOT_PROOFS_NOT_CHECKED: &str = "ballot proofs not checked";

/// The warning of a full check with its ballot proofs: the proofs of the packages outside the
/// counted set (superseded, excluded) are not checked, and the hub may have deleted them.
pub const PROOFS_COUNTED_ONLY: &str = "proofs checked for the counted set only";

/// The warning of a check of an election frozen before protocol 14: its freeze binds no body.
pub const BODIES_NOT_BOUND: &str = "bodies not bound by the freeze";

/// The `error` of a [`ReportCode::ReceiptParamsMismatch`] report.
pub const RECEIPT_NOT_OF_ELECTION: &str = "the receipt's params are not the params the trusted \
    wardens and the organizer signed for this election: this receipt does not belong to the \
    election as published";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Verdict {
    /// Every check passed on the served data.
    Verified,
    /// The served data is wrong: a `VerifyError`, a policy that does not bind the params.
    Refuted,
    /// No verdict: a fetch failed or was cut off, a limit, a missing policy, bad input, a
    /// receipt of other params than the election's.
    Incomplete,
    /// No manifest yet, or no tally yet.
    NotClosed,
    /// Written by the page that stopped the run (it terminates the Worker); never returned here.
    Cancelled,
}

/// A reason a reader must tell apart from the others, beside the human `error` text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportCode {
    /// `incomplete`: the receipt's params are not the election's authenticated params. The
    /// receipt is unsigned, so this says nothing about the hub's data.
    ReceiptParamsMismatch,
    /// `incomplete`: ballot proofs were asked for and the hub serves no ballot policy.
    NoBallotPolicy,
    /// `incomplete`: the hub serves no body for a counted package (`VerifyError::BodyMissing`).
    BodyMissing,
    /// `refuted`: the hub lists another body for a counted package than the freeze bound, with a
    /// valid proof (`VerifyError::Substituted`).
    Substituted,
    /// `incomplete`: no listing of an excluded package serves its signed complaint
    /// (`VerifyError::ComplaintMissing`).
    ComplaintMissing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CheckKind {
    Full,
    FullWithProofs,
    Light,
}

/// Where the trusted list came from; recorded, never acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TrustSource {
    User,
    Config,
    /// The hub's own warden list: a self-consistency check, never an independent one.
    Hub,
}

impl TrustSource {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "user" => Some(TrustSource::User),
            "config" => Some(TrustSource::Config),
            "hub" => Some(TrustSource::Hub),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Consistency {
    Consistent,
    NoCrossCheck,
}

/// A receipt's fate. The light check knows only `counted` and the counted-set fields.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReceiptReport {
    pub pkg_digest: String,
    pub logged: Option<bool>,
    pub batch_no: Option<u32>,
    pub position: Option<u32>,
    pub voter_id: Option<String>,
    pub final_for_voter: Option<bool>,
    pub excluded: Option<bool>,
    pub counted: bool,
    /// The run compared the served params with the receipt's before anything else.
    pub pinned: bool,
    /// Light check: the receipt's index among the certified counted digests, sorted.
    pub counted_index: Option<u64>,
    /// Light check: how many packages the certified counted set holds.
    pub counted_total: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub verdict: Verdict,
    /// `null` for a transcript.
    pub hub_url: Option<String>,
    pub election_id: String,
    pub params_digest: Option<String>,
    pub manifest_head: Option<String>,
    /// The state the check proved: `finished` or `failed_inconsistent`.
    pub state: Option<String>,
    /// The tally the check recomputed, as decimal strings: the params' fields, the packed lanes
    /// of the ballot policy. `null` without a proven tally.
    pub tally: Option<Vec<String>>,
    pub consistency: Option<Consistency>,
    pub excluded_count: Option<u64>,
    pub partials: Option<u64>,
    /// Size of the counted set a full check rebuilt; `null` without one.
    pub counted_count: Option<u64>,
    pub check_kind: CheckKind,
    /// Every counted ballot proof was checked against the bound policy, and passed.
    pub ballot_proofs_checked: bool,
    /// The freeze certificate binds the counted bodies (`proofs_root`); `false` for an election
    /// frozen before protocol 14. `null` without a verified full check.
    pub bodies_bound_by_freeze: Option<bool>,
    /// What a verdict does not cover, e.g. [`BALLOT_PROOFS_NOT_CHECKED`].
    pub warnings: Vec<String>,
    pub receipt: Option<ReceiptReport>,
    /// `null` when the caller passed none of `user`, `config`, `hub`.
    pub trust_source: Option<TrustSource>,
    /// Lowercase hex SHA-256 of the trusted list text as passed; `null` for `hub`.
    pub trust_list_sha256: Option<String>,
    pub bytes_received: u64,
    pub error: Option<String>,
    /// Set only for the reasons [`ReportCode`] names; `error` still carries the text.
    pub error_code: Option<ReportCode>,
}

impl Report {
    /// An `incomplete` report with nothing proven yet.
    pub fn new(
        hub_url: Option<&str>,
        election_id_hex: &str,
        trusted_list_text: &str,
        trust_source: &str,
        check_kind: CheckKind,
    ) -> Self {
        Report {
            verdict: Verdict::Incomplete,
            hub_url: hub_url.map(str::to_string),
            election_id: election_id_hex.to_string(),
            params_digest: None,
            manifest_head: None,
            state: None,
            tally: None,
            consistency: None,
            excluded_count: None,
            partials: None,
            counted_count: None,
            check_kind,
            ballot_proofs_checked: false,
            bodies_bound_by_freeze: None,
            warnings: Vec::new(),
            receipt: None,
            trust_source: TrustSource::parse(trust_source),
            trust_list_sha256: (TrustSource::parse(trust_source) != Some(TrustSource::Hub))
                .then(|| hex::encode(Sha256::digest(trusted_list_text.as_bytes()))),
            bytes_received: 0,
            error: None,
            error_code: None,
        }
    }

    /// Serializing these types cannot fail; the fallback keeps the export panic-free.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| r#"{"verdict":"incomplete"}"#.to_string())
    }

    pub(crate) fn stop(&mut self, verdict: Verdict, error: String) {
        self.verdict = verdict;
        self.error = Some(error);
    }

    pub(crate) fn fetch_failed(&mut self, e: SdkError) {
        let (verdict, error) = fetch_verdict(e);
        self.stop(verdict, error);
    }

    /// The receipt's params are not the authenticated ones: `incomplete`, never `refuted`.
    pub(crate) fn receipt_mismatch(&mut self) {
        self.stop(Verdict::Incomplete, RECEIPT_NOT_OF_ELECTION.into());
        self.error_code = Some(ReportCode::ReceiptParamsMismatch);
    }

    /// Proofs were asked for and there is no policy to check them against: no verdict.
    pub(crate) fn no_ballot_policy(&mut self) {
        self.stop(
            Verdict::Incomplete,
            format!(
                "{BALLOT_PROOFS_NOT_CHECKED}: the hub serves no ballot policy for this election"
            ),
        );
        self.error_code = Some(ReportCode::NoBallotPolicy);
    }

    pub(crate) fn refuted(&mut self, e: VerifyError) {
        match e {
            VerifyError::BodyMissing { .. } => self.error_code = Some(ReportCode::BodyMissing),
            VerifyError::Substituted { .. } => self.error_code = Some(ReportCode::Substituted),
            VerifyError::ComplaintMissing { .. } => {
                self.error_code = Some(ReportCode::ComplaintMissing)
            }
            _ => {}
        }
        let (verdict, error) = verify_verdict(e);
        self.stop(verdict, error);
    }

    /// A full check that passed; without its proofs it says so in `warnings`.
    pub(crate) fn proven(&mut self, c: CheckedElection, with_proofs: bool) {
        self.counted_count = Some(c.counted);
        let o = c.outcome;
        self.verdict = Verdict::Verified;
        self.params_digest = Some(hex::encode(c.params.digest()));
        self.manifest_head = Some(hex::encode(c.manifest_head));
        self.set_outcome(o.state, &o.tally, o.consistency);
        self.excluded_count = Some(o.excluded as u64);
        self.partials = Some(o.partials as u64);
        self.ballot_proofs_checked = with_proofs;
        self.bodies_bound_by_freeze = Some(o.bodies_bound_by_freeze);
        let said = (self.warnings.iter()).any(|w| w.starts_with(BALLOT_PROOFS_NOT_CHECKED));
        if !with_proofs && !said {
            self.warnings.push(BALLOT_PROOFS_NOT_CHECKED.into());
        }
        if with_proofs {
            self.warnings.push(PROOFS_COUNTED_ONLY.into());
        }
        if !o.bodies_bound_by_freeze {
            self.warnings.push(BODIES_NOT_BOUND.into());
        }
        if let Some(r) = self.receipt.as_mut()
            && let Some(s) = c.receipt
        {
            fill_receipt(r, s);
        }
    }

    pub(crate) fn set_outcome(
        &mut self,
        state: ElectionState,
        tally: &[u64],
        consistency: tally::Consistency,
    ) {
        self.state = Some(state.as_db_str().to_string());
        if state == ElectionState::Finished {
            self.tally = Some(tally.iter().map(u64::to_string).collect());
            self.consistency = Some(match consistency {
                tally::Consistency::Consistent => Consistency::Consistent,
                tally::Consistency::NoCrossCheck => Consistency::NoCrossCheck,
            });
        }
    }
}

/// A failed fetch, or a verdict the SDK carried as one.
pub(crate) fn fetch_verdict(e: SdkError) -> (Verdict, String) {
    match e {
        SdkError::NotClosed | SdkError::KeySetNotReady => (Verdict::NotClosed, e.to_string()),
        SdkError::Verify(v) => verify_verdict(v),
        // Untrusted hub text, cut as `decode_api_error` cuts it and quoted as the hub's.
        SdkError::Api(a) => {
            let said: String = a
                .detail
                .chars()
                .take(crate::decode::MAX_DETAIL_CHARS)
                .collect();
            let error = format!("hub error {:?} (the hub's own words: {said:?})", a.code);
            (Verdict::Incomplete, error)
        }
        e => (Verdict::Incomplete, e.to_string()),
    }
}

/// A check that stopped on the served data. An election not yet tallied, or failed by a
/// timeout, has no tally to prove: that is no verdict.
pub(crate) fn verify_verdict(e: VerifyError) -> (Verdict, String) {
    let verdict = match e {
        VerifyError::NotVerifiable(s) if !s.is_terminal() => Verdict::NotClosed,
        // No verdict on a proof the hub does not serve.
        VerifyError::NotVerifiable(_)
        | VerifyError::BodyMissing { .. }
        | VerifyError::ComplaintMissing { .. } => Verdict::Incomplete,
        _ if awaits_tally(&e) => Verdict::Incomplete,
        _ => Verdict::Refuted,
    };
    (verdict, e.to_string())
}

/// Evidence a hub publishes only at or after the tally, or the ballot policy an earlier
/// complaint needs: missing, it proves nothing either way (a closing election has no exclusion
/// set yet).
pub(crate) fn awaits_tally(e: &VerifyError) -> bool {
    matches!(
        e,
        VerifyError::MissingExclusionSet
            | VerifyError::MissingFreezeRequest
            | VerifyError::MissingFreezeCertificate
            | VerifyError::Tally(TallyError::ComplaintNeedsPolicy { .. })
    )
}

fn fill_receipt(r: &mut ReceiptReport, s: ReceiptStatus) {
    r.logged = Some(s.logged.is_some());
    r.batch_no = s.logged.map(|(b, _)| b);
    r.position = s.logged.map(|(_, p)| p);
    r.voter_id = s.voter_id.map(hex::encode);
    // Unknown, not false, for a package the log does not hold.
    r.final_for_voter = s.logged.map(|_| s.final_for_voter);
    r.excluded = s.logged.map(|_| s.excluded);
    r.counted = s.counted;
}

/// The progress callback's argument, as JSON.
pub fn progress_json(p: &Progress) -> String {
    let phase = match p.phase {
        Phase::Batches => "batches",
        Phase::Revisit => "revisit",
        Phase::Proofs => "proofs",
    };
    format!(
        "{{\"phase\":\"{phase}\",\"batchesDone\":{},\"batchesTotal\":{},\"proofsChecked\":{}}}",
        p.batches_done, p.batches_total, p.proofs_checked
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An earlier complaint with no policy to admit it is no verdict; a bad one refutes.
    #[test]
    fn a_complaint_that_needs_the_policy_is_incomplete() {
        let needs = TallyError::ComplaintNeedsPolicy {
            index: 3,
            digest: [1; 32],
        };
        assert_eq!(
            verify_verdict(VerifyError::Tally(needs)).0,
            Verdict::Incomplete
        );
        let bad = TallyError::BadComplaint {
            index: 3,
            digest: [1; 32],
            reason: "unsupported version".into(),
        };
        assert_eq!(verify_verdict(VerifyError::Tally(bad)).0, Verdict::Refuted);
    }

    /// F2: an excluded package whose complaint is not served is no verdict, with its code.
    #[test]
    fn an_unserved_complaint_is_incomplete() {
        let mut r = Report::new(None, "00", "", "user", CheckKind::Full);
        r.refuted(VerifyError::ComplaintMissing { digest: [1; 32] });
        assert_eq!(r.verdict, Verdict::Incomplete);
        assert_eq!(r.error_code, Some(ReportCode::ComplaintMissing));
        let json: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
        assert_eq!(json["errorCode"], "complaint_missing");
    }
}
