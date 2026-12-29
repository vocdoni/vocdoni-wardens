//! The whole-election verifier and the light receipt check (spec "WASM verifier"). Every hub
//! byte is hostile: params are authenticated before the policy is read, the policy is bound to
//! them before any proof, and a run never falls back to another trust anchor.
use std::time::Duration;

use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::validator::PolicyValidator;
use wardens_circuit::validator::StarkValidator;
use wardens_complaint::wardens::AuditingComplaintVerifier;
use wardens_protocol::ElectionId;
use wardens_protocol::complaint::ComplaintVerifier;
use wardens_protocol::crypto::WardenPublicKey;
use wardens_protocol::params::{ElectionParams, TrustedWardens, parse_warden_list};
use wardens_protocol::state::ElectionState;
use wardens_protocol::validator::BallotValidator;
use wardens_sdk::{
    CheckOptions, HubClient, OnProgress, ReceiptError, SdkError, Transcript, VerifyError,
    fetch_key_set, verify_ballot_counted_light, verify_election_with,
};

use crate::report::{
    CheckKind, ReceiptReport, Report, TrustSource, Verdict, awaits_tally, fetch_verdict,
};

/// One request, body included: a 64 MiB batch on a slow link.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// The SDK's streaming check of an election against `trusted_list_text` (`hub` with an empty
/// list: the hub's `/v1/wardens`), its ballot proofs too with `check_ballot_proofs`; a report
/// without them warns [`BALLOT_PROOFS_NOT_CHECKED`](crate::report::BALLOT_PROOFS_NOT_CHECKED). `expected_params_hex` pins the params first.
#[allow(clippy::too_many_arguments)]
pub async fn verify_election(
    hub_url: &str,
    election_id_hex: &str,
    trusted_list_text: &str,
    trust_source: &str,
    check_ballot_proofs: bool,
    receipt_hex: Option<&str>,
    expected_params_hex: Option<&str>,
    progress: Option<OnProgress<'_>>,
) -> Report {
    let mut r = Report::new(
        Some(hub_url),
        election_id_hex,
        trusted_list_text,
        trust_source,
        CheckKind::Full,
    );
    match HubClient::new(hub_url, REQUEST_TIMEOUT) {
        Ok(client) => {
            let args = Args {
                election_id_hex,
                trusted_list_text,
                trust_source,
            };
            let run = Run {
                check_ballot_proofs,
                receipt_hex,
                expected_params_hex,
            };
            let validator = StarkValidator::auditing();
            let checkers = Checkers {
                complaints: &AuditingComplaintVerifier::new(),
                validator: &validator,
            };
            election(&client, &mut r, &args, run, checkers, progress).await;
            r.bytes_received = client.bytes_received();
        }
        Err(e) => r.fetch_failed(e),
    }
    r
}

/// What a full check verifies complaints and ballot proofs with: the wardens' complaint proof
/// and the ballot STARK, or a test's fakes.
#[derive(Clone, Copy)]
pub struct Checkers<'a> {
    pub complaints: &'a dyn ComplaintVerifier,
    /// Fresh: the election's policy is registered in it once bound to the params.
    pub validator: &'a dyn PolicyValidator,
}

/// [`verify_election`] over a recorded [`Transcript`] instead of a hub.
pub async fn verify_election_bytes(
    transcript: &[u8],
    election_id_hex: &str,
    trusted_list_text: &str,
    trust_source: &str,
    check_ballot_proofs: bool,
    receipt_hex: Option<&str>,
    expected_params_hex: Option<&str>,
) -> Report {
    let validator = StarkValidator::auditing();
    let checkers = Checkers {
        complaints: &AuditingComplaintVerifier::new(),
        validator: &validator,
    };
    verify_election_bytes_with(
        transcript,
        election_id_hex,
        trusted_list_text,
        trust_source,
        (check_ballot_proofs, receipt_hex, expected_params_hex),
        checkers,
    )
    .await
}

/// [`verify_election_bytes`] with the caller's [`Checkers`]; `(check_ballot_proofs,
/// receipt_hex, expected_params_hex)` as there.
pub async fn verify_election_bytes_with(
    transcript: &[u8],
    election_id_hex: &str,
    trusted_list_text: &str,
    trust_source: &str,
    (check_ballot_proofs, receipt_hex, expected_params_hex): (bool, Option<&str>, Option<&str>),
    checkers: Checkers<'_>,
) -> Report {
    let mut r = Report::new(
        None,
        election_id_hex,
        trusted_list_text,
        trust_source,
        CheckKind::Full,
    );
    match Transcript::decode(transcript) {
        Ok(t) => {
            let client = HubClient::replay(t);
            let args = Args {
                election_id_hex,
                trusted_list_text,
                trust_source,
            };
            let run = Run {
                check_ballot_proofs,
                receipt_hex,
                expected_params_hex,
            };
            election(&client, &mut r, &args, run, checkers, None).await;
            r.bytes_received = client.bytes_received();
        }
        Err(e) => r.stop(Verdict::Incomplete, format!("transcript: {e}")),
    }
    r
}

/// The light receipt check of an election, pinned to the voter's canonical params
/// `expected_params_hex` of `election_id_hex` before anything else is fetched. `hub` is refused.
pub async fn check_receipt(
    hub_url: &str,
    election_id_hex: &str,
    pkg_digest_hex: &str,
    trusted_list_text: &str,
    trust_source: &str,
    expected_params_hex: &str,
) -> Report {
    let mut r = Report::new(
        Some(hub_url),
        election_id_hex,
        trusted_list_text,
        trust_source,
        CheckKind::Light,
    );
    match HubClient::new(hub_url, REQUEST_TIMEOUT) {
        Ok(client) => {
            let args = Args {
                election_id_hex,
                trusted_list_text,
                trust_source,
            };
            light(&client, &mut r, &args, pkg_digest_hex, expected_params_hex).await;
            r.bytes_received = client.bytes_received();
        }
        Err(e) => r.fetch_failed(e),
    }
    r
}

/// [`check_receipt`] of a verification code (SPEC.md "Verification code"), for native callers:
/// the code is resolved against the hub's params, then checked pinned to them. A code of other
/// params is `incomplete` `receipt_params_mismatch`, never refuted.
pub async fn check_receipt_code(
    hub_url: &str,
    code: &str,
    trusted_list_text: &str,
    trust_source: &str,
) -> Report {
    let decoded = wardens_sdk::ReceiptCode::decode(code);
    let id_hex = decoded
        .map(|c| hex::encode(c.election_id))
        .unwrap_or_default();
    let mut r = Report::new(
        Some(hub_url),
        &id_hex,
        trusted_list_text,
        trust_source,
        CheckKind::Light,
    );
    let c = match decoded {
        Ok(c) => c,
        Err(e) => {
            r.stop(Verdict::Incomplete, format!("verification code: {e}"));
            return r;
        }
    };
    let client = match HubClient::new(hub_url, REQUEST_TIMEOUT) {
        Ok(client) => client,
        Err(e) => {
            r.fetch_failed(e);
            return r;
        }
    };
    match wardens_sdk::resolve_receipt_code(&client, &c).await {
        Ok(params) => {
            let args = Args {
                election_id_hex: &id_hex,
                trusted_list_text,
                trust_source,
            };
            let (digest, params) = (hex::encode(c.pkg_digest), hex::encode(params.canonical()));
            light(&client, &mut r, &args, &digest, &params).await;
        }
        Err(SdkError::ReceiptCodeParams) => {
            r.receipt = Some(ReceiptReport {
                pkg_digest: hex::encode(c.pkg_digest),
                pinned: true,
                ..ReceiptReport::default()
            });
            r.receipt_mismatch();
        }
        Err(e) => r.fetch_failed(e),
    }
    r.bytes_received = client.bytes_received();
    r
}

/// [`check_receipt`] over a recorded [`Transcript`]; native tests only, not exported.
pub async fn check_receipt_bytes(
    transcript: &[u8],
    election_id_hex: &str,
    pkg_digest_hex: &str,
    trusted_list_text: &str,
    trust_source: &str,
    expected_params_hex: &str,
) -> Report {
    let mut r = Report::new(
        None,
        election_id_hex,
        trusted_list_text,
        trust_source,
        CheckKind::Light,
    );
    match Transcript::decode(transcript) {
        Ok(t) => {
            let client = HubClient::replay(t);
            let args = Args {
                election_id_hex,
                trusted_list_text,
                trust_source,
            };
            light(&client, &mut r, &args, pkg_digest_hex, expected_params_hex).await;
            r.bytes_received = client.bytes_received();
        }
        Err(e) => r.stop(Verdict::Incomplete, format!("transcript: {e}")),
    }
    r
}

struct Args<'a> {
    election_id_hex: &'a str,
    trusted_list_text: &'a str,
    trust_source: &'a str,
}

/// What a full check asks beyond the election and its anchor.
struct Run<'a> {
    check_ballot_proofs: bool,
    receipt_hex: Option<&'a str>,
    expected_params_hex: Option<&'a str>,
}

/// The trust anchor of a run: the caller's list, or the hub's own warden list.
enum Anchor {
    List(TrustedWardens),
    Hub,
}

impl Args<'_> {
    /// The election id and the trust anchor; any error stops the run before a request. `hub`
    /// takes no list: a run never mixes the caller's list with the hub's.
    fn parse(&self) -> Result<(ElectionId, Anchor), String> {
        let id = parse_hex32(self.election_id_hex).ok_or("election id: 32-byte hex expected")?;
        match TrustSource::parse(self.trust_source) {
            None => return Err("trust source: user, config or hub expected".into()),
            Some(TrustSource::Hub) if self.trusted_list_text.is_empty() => {
                return Ok((id, Anchor::Hub));
            }
            Some(TrustSource::Hub) => {
                return Err("trust source hub: the trusted list must be empty".into());
            }
            Some(_) => {}
        }
        let list =
            parse_warden_list(self.trusted_list_text).map_err(|e| format!("trusted list: {e}"))?;
        if list.is_empty() {
            return Err("trusted list: no warden".into());
        }
        let trusted = TrustedWardens::from_public_keys(list.into_iter().map(|(pk, _)| pk))
            .map_err(|e| format!("trusted list: {e}"))?;
        Ok((id, Anchor::List(trusted)))
    }
}

/// The hub's `/v1/wardens`, every listed warden, as the anchor of a self-consistency check.
async fn hub_wardens(client: &HubClient) -> Result<TrustedWardens, (Verdict, String)> {
    let r = client.wardens().await.map_err(fetch_verdict)?;
    let keys = (r.wardens.iter())
        .map(|w| WardenPublicKey::from_bytes(&w.slh_pk))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| (Verdict::Incomplete, format!("hub warden list: {e}")))?;
    if keys.is_empty() {
        return Err((Verdict::Incomplete, "hub warden list: no warden".into()));
    }
    TrustedWardens::from_public_keys(keys)
        .map_err(|e| (Verdict::Incomplete, format!("hub warden list: {e}")))
}

/// 32 bytes of hex, with an optional `0x`, either case.
pub(crate) fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

async fn election(
    client: &HubClient,
    r: &mut Report,
    args: &Args<'_>,
    run: Run<'_>,
    checkers: Checkers<'_>,
    progress: Option<OnProgress<'_>>,
) {
    let (id, anchor) = match args.parse() {
        Ok(x) => x,
        Err(e) => return r.stop(Verdict::Incomplete, e),
    };
    let receipt = match run.receipt_hex.map(|h| parse_hex32(h).ok_or(h)).transpose() {
        Ok(d) => d,
        Err(_) => return r.stop(Verdict::Incomplete, "receipt: 32-byte hex expected".into()),
    };
    let pinned = match run.expected_params_hex.map(|h| pinned_params(h, &id)) {
        Some(Err(e)) => return r.stop(Verdict::Incomplete, e),
        Some(Ok(p)) => Some(p),
        None => None,
    };
    r.receipt = receipt.map(|d| ReceiptReport {
        pkg_digest: hex::encode(d),
        pinned: pinned.is_some(),
        ..ReceiptReport::default()
    });
    let trusted = match anchor {
        Anchor::List(t) => t,
        Anchor::Hub => match hub_wardens(client).await {
            Ok(t) => t,
            Err((verdict, e)) => return r.stop(verdict, e),
        },
    };
    let params = match fetch_key_set(client, &id, &trusted).await {
        Ok(Ok(vks)) => vks.params,
        Ok(Err(e)) => return r.refuted(e),
        Err(e) => return r.fetch_failed(e),
    };
    // The served params are authenticated here; the receipt is unsigned, so a difference proves
    // nothing about the hub's data. Checked before the policy or anything else is read.
    if pinned.as_ref().is_some_and(|p| *p != params) {
        return r.receipt_mismatch();
    }
    r.params_digest = Some(hex::encode(params.digest()));
    // Pinned, so the second fetch serves the params the policy was bound to.
    let mut opts = CheckOptions {
        receipt,
        progress,
        pinned: pinned.as_ref(),
        expected: Some(&params),
        ..CheckOptions::new(checkers.complaints)
    };
    let mut with_proofs = false;
    if run.check_ballot_proofs {
        r.check_kind = CheckKind::FullWithProofs;
    }
    // The policy's suite, bound to the signed `ballot_rules`, decides which complaint proofs the
    // election takes; without one only the current suite's.
    let policy = match client.policy(&id).await {
        Ok(p) => p,
        Err(e) => {
            let (verdict, e) = fetch_verdict(e);
            return r.stop(verdict, e);
        }
    };
    if run.check_ballot_proofs {
        match bind_policy(policy.as_deref(), &params, checkers.validator) {
            Ok(true) => {
                opts.validator = Some(checkers.validator as &dyn BallotValidator);
                with_proofs = true;
            }
            // No policy to check against (an election finished before policies were stored, or
            // a hub that withholds it): no verdict; `--no-proofs` audits the rest.
            Ok(false) => return r.no_ballot_policy(),
            Err((verdict, e)) => return r.stop(verdict, e),
        }
    }
    if let Some(bytes) = &policy
        && let Err((verdict, e)) = bind_complaints(bytes, &params, checkers.complaints)
    {
        return r.stop(verdict, e);
    }
    let e = match verify_election_with(client, &id, &trusted, opts).await {
        Ok(Ok(c)) => return r.proven(c, with_proofs),
        Ok(Err(e)) | Err(SdkError::Verify(e)) => e,
        Err(e) => return r.fetch_failed(e),
    };
    if !awaits_tally(&e) {
        return r.refuted(e);
    }
    // The unauthenticated state only chooses between the two non-verdicts.
    let verdict = match client.result(&id).await {
        Ok(res) if !res.state.is_terminal() => Verdict::NotClosed,
        _ => Verdict::Incomplete,
    };
    r.stop(verdict, e.to_string());
}

/// The hub's policy (capped), strictly decoded, registered in the fresh `validator` and bound to
/// the authenticated `params`; `false` when the hub serves none (404). Unusable is `incomplete`;
/// one that does not bind the params is `refuted`.
fn bind_policy(
    bytes: Option<&[u8]>,
    params: &ElectionParams,
    validator: &dyn PolicyValidator,
) -> Result<bool, (Verdict, String)> {
    let Some(bytes) = bytes else {
        return Ok(false);
    };
    let policy = StarkElectionParams::decode(bytes)
        .map_err(|e| (Verdict::Incomplete, format!("policy: {e}")))?;
    (validator.register(&policy)).map_err(|e| (Verdict::Incomplete, format!("policy: {e}")))?;
    (validator.serves(params)).map_err(|e| (Verdict::Refuted, format!("policy: {e}")))?;
    Ok(true)
}

/// The policy bound in the complaint verifier, which takes the complaint version its suite
/// names; unusable bytes are `incomplete`, a policy that does not bind the params `refuted`.
fn bind_complaints(
    bytes: &[u8],
    params: &ElectionParams,
    complaints: &dyn ComplaintVerifier,
) -> Result<(), (Verdict, String)> {
    StarkElectionParams::decode(bytes)
        .map_err(|e| (Verdict::Incomplete, format!("policy: {e}")))?;
    (complaints.bind_policy(params, bytes)).map_err(|e| (Verdict::Refuted, format!("policy: {e}")))
}

async fn light(
    client: &HubClient,
    r: &mut Report,
    args: &Args<'_>,
    pkg_digest_hex: &str,
    expected_params_hex: &str,
) {
    let (id, trusted) = match args.parse() {
        Ok((id, Anchor::List(t))) => (id, t),
        Ok((_, Anchor::Hub)) => {
            return r.stop(
                Verdict::Incomplete,
                "the light check needs a trusted list".into(),
            );
        }
        Err(e) => return r.stop(Verdict::Incomplete, e),
    };
    let Some(digest) = parse_hex32(pkg_digest_hex) else {
        return r.stop(Verdict::Incomplete, "receipt: 32-byte hex expected".into());
    };
    let expected = match pinned_params(expected_params_hex, &id) {
        Ok(p) => p,
        Err(e) => return r.stop(Verdict::Incomplete, e),
    };
    r.params_digest = Some(hex::encode(expected.digest()));
    r.receipt = Some(ReceiptReport {
        pkg_digest: hex::encode(digest),
        pinned: true,
        ..ReceiptReport::default()
    });
    let answer = verify_ballot_counted_light(client, &id, &trusted, &expected, &digest).await;
    match answer {
        Ok(Ok(l)) => {
            r.verdict = Verdict::Verified;
            r.set_outcome(ElectionState::Finished, &l.tally, l.consistency);
            if let Some(rr) = r.receipt.as_mut() {
                rr.counted = true;
                rr.counted_index = Some(l.position);
                rr.counted_total = Some(l.counted);
            }
        }
        // Every check passed and a verified absence proof shows the certified counted set does
        // not hold the receipt. A 404 there is a failed fetch; a bad proof is refuted.
        Ok(Err(ReceiptError::NotCounted(_))) => {
            r.verdict = Verdict::Verified;
            r.state = Some(ElectionState::Finished.as_db_str().to_string());
        }
        // The full check's answer, never the light check's: nothing proven.
        Ok(Err(e @ ReceiptError::NotFound)) => r.stop(Verdict::Incomplete, e.to_string()),
        Ok(Err(ReceiptError::NoTally(s))) if !s.is_terminal() => {
            r.stop(Verdict::NotClosed, ReceiptError::NoTally(s).to_string())
        }
        // The light check cannot prove a failure: the full check can.
        Ok(Err(e @ ReceiptError::NoTally(_))) => r.stop(Verdict::Incomplete, e.to_string()),
        Ok(Err(ReceiptError::ReceiptParams)) => {
            r.params_digest = None;
            r.receipt_mismatch();
        }
        Ok(Err(ReceiptError::Verify(e))) => r.refuted(e),
        Err(SdkError::Verify(VerifyError::MissingFreezeCertificate)) => r.stop(
            Verdict::NotClosed,
            VerifyError::MissingFreezeCertificate.to_string(),
        ),
        Err(e) => r.fetch_failed(e),
    }
}

/// A receipt's params: canonical, of the requested election.
fn pinned_params(hex_params: &str, id: &ElectionId) -> Result<ElectionParams, String> {
    let s = hex_params.strip_prefix("0x").unwrap_or(hex_params);
    let bytes = hex::decode(s).map_err(|_| "receipt params: hex expected".to_string())?;
    let p = ElectionParams::decode_canonical(&bytes).map_err(|e| format!("receipt params: {e}"))?;
    if p.election_id != *id {
        return Err("receipt params: of another election".into());
    }
    Ok(p)
}
