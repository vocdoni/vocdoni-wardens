//! The whole-election verifier and the light receipt check (spec "WASM verifier"). Every hub
//! byte is hostile: params are authenticated before the policy is read, the policy is bound to
//! them before any proof, and a run never falls back to another trust anchor.
use std::time::Duration;

use wardens_ballot::params::StarkElectionParams;
use wardens_circuit::validator::StarkValidator;
use wardens_complaint::wardens::WardensComplaintVerifier;
use wardens_protocol::ElectionId;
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

/// The SDK's streaming check of election `election_id_hex` on the hub at `hub_url`, against the
/// trusted list `trusted_list_text` (README format). A verified election is checked with the
/// wardens' complaint proofs and, with `check_ballot_proofs`, every ballot proof against the
/// hub's policy once it is bound to the params. With `receipt_hex`, the report says what became
/// of that package.
pub async fn verify_election(
    hub_url: &str,
    election_id_hex: &str,
    trusted_list_text: &str,
    trust_source: &str,
    check_ballot_proofs: bool,
    receipt_hex: Option<&str>,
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
            election(
                &client,
                &mut r,
                &args,
                check_ballot_proofs,
                receipt_hex,
                progress,
            )
            .await;
            r.bytes_received = client.bytes_received();
        }
        Err(e) => r.fetch_failed(e),
    }
    r
}

/// [`verify_election`] over a recorded [`Transcript`] instead of a hub.
pub async fn verify_election_bytes(
    transcript: &[u8],
    election_id_hex: &str,
    trusted_list_text: &str,
    trust_source: &str,
    check_ballot_proofs: bool,
    receipt_hex: Option<&str>,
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
            election(
                &client,
                &mut r,
                &args,
                check_ballot_proofs,
                receipt_hex,
                None,
            )
            .await;
            r.bytes_received = client.bytes_received();
        }
        Err(e) => r.stop(Verdict::Incomplete, format!("transcript: {e}")),
    }
    r
}

/// The light receipt check of a verified election: the voter's retained params
/// (`expected_params_hex`, canonical encoding) must be of election `election_id_hex`, then the
/// SDK pins the served params to them before anything else is fetched.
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

impl Args<'_> {
    /// The election id and the trust anchor; any error stops the run before a request.
    fn parse(&self) -> Result<(ElectionId, TrustedWardens), String> {
        let id = parse_hex32(self.election_id_hex).ok_or("election id: 32-byte hex expected")?;
        if TrustSource::parse(self.trust_source).is_none() {
            return Err("trust source: user, config or hub expected".into());
        }
        let list =
            parse_warden_list(self.trusted_list_text).map_err(|e| format!("trusted list: {e}"))?;
        if list.is_empty() {
            return Err("trusted list: no warden".into());
        }
        let trusted = TrustedWardens::from_public_keys(list.into_iter().map(|(pk, _)| pk))
            .map_err(|e| format!("trusted list: {e}"))?;
        Ok((id, trusted))
    }
}

/// 32 bytes of hex, with an optional `0x`, either case.
fn parse_hex32(s: &str) -> Option<[u8; 32]> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let mut out = [0u8; 32];
    hex::decode_to_slice(s, &mut out).ok()?;
    Some(out)
}

async fn election(
    client: &HubClient,
    r: &mut Report,
    args: &Args<'_>,
    check_ballot_proofs: bool,
    receipt_hex: Option<&str>,
    progress: Option<OnProgress<'_>>,
) {
    let (id, trusted) = match args.parse() {
        Ok(x) => x,
        Err(e) => return r.stop(Verdict::Incomplete, e),
    };
    let receipt = match receipt_hex.map(|h| parse_hex32(h).ok_or(h)).transpose() {
        Ok(d) => d,
        Err(_) => return r.stop(Verdict::Incomplete, "receipt: 32-byte hex expected".into()),
    };
    r.receipt = receipt.map(|d| ReceiptReport {
        pkg_digest: hex::encode(d),
        ..ReceiptReport::default()
    });
    let params = match fetch_key_set(client, &id, &trusted).await {
        Ok(Ok(vks)) => vks.params,
        Ok(Err(e)) => return r.refuted(e),
        Err(e) => return r.fetch_failed(e),
    };
    r.params_digest = Some(hex::encode(params.digest()));
    let complaints = WardensComplaintVerifier;
    let validator = StarkValidator::new();
    let mut opts = CheckOptions {
        receipt,
        progress,
        ..CheckOptions::default()
    };
    let with_proofs = params.verified() && check_ballot_proofs;
    if params.verified() {
        // Pinned, so the second fetch serves the params the policy was bound to.
        opts.complaints = Some(&complaints);
        opts.expected = Some(&params);
    }
    if with_proofs {
        r.check_kind = CheckKind::FullWithProofs;
        if let Err((verdict, e)) = bind_policy(client, &id, &params, &validator).await {
            return r.stop(verdict, e);
        }
        opts.validator = Some(&validator);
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

/// The hub's policy for `id`, capped, strictly decoded, registered in the fresh `validator` and
/// bound to the authenticated `params`. Missing or unusable is `incomplete`; one that does not
/// bind the params is `refuted`.
async fn bind_policy(
    client: &HubClient,
    id: &ElectionId,
    params: &ElectionParams,
    validator: &StarkValidator,
) -> Result<(), (Verdict, String)> {
    let bytes = match client.policy(id).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            return Err((
                Verdict::Incomplete,
                "the hub serves no ballot policy for this election".into(),
            ));
        }
        Err(e) => return Err(fetch_verdict(e)),
    };
    let policy = StarkElectionParams::decode(&bytes)
        .map_err(|e| (Verdict::Incomplete, format!("policy: {e}")))?;
    (validator.register(policy)).map_err(|e| (Verdict::Incomplete, format!("policy: {e}")))?;
    (validator.serves(params)).map_err(|e| (Verdict::Refuted, format!("policy: {e}")))
}

async fn light(
    client: &HubClient,
    r: &mut Report,
    args: &Args<'_>,
    pkg_digest_hex: &str,
    expected_params_hex: &str,
) {
    let (id, trusted) = match args.parse() {
        Ok(x) => x,
        Err(e) => return r.stop(Verdict::Incomplete, e),
    };
    let Some(digest) = parse_hex32(pkg_digest_hex) else {
        return r.stop(Verdict::Incomplete, "receipt: 32-byte hex expected".into());
    };
    let expected = match receipt_params(expected_params_hex, &id) {
        Ok(p) => p,
        Err(e) => return r.stop(Verdict::Incomplete, e),
    };
    r.params_digest = Some(hex::encode(expected.digest()));
    r.receipt = Some(ReceiptReport {
        pkg_digest: hex::encode(digest),
        ..ReceiptReport::default()
    });
    match verify_ballot_counted_light(client, &id, &trusted, &expected, &digest).await {
        Ok(Ok(l)) => {
            r.verdict = Verdict::Verified;
            r.set_outcome(ElectionState::Finished, &l.tally, l.consistency);
            if let Some(rr) = r.receipt.as_mut() {
                rr.counted = true;
                rr.counted_index = Some(l.position);
                rr.counted_total = Some(l.counted);
            }
        }
        // Every check passed; the certified counted set does not hold the receipt.
        Ok(Err(ReceiptError::NotCounted(_) | ReceiptError::NotFound)) => {
            r.verdict = Verdict::Verified;
            r.state = Some(ElectionState::Finished.as_db_str().to_string());
        }
        Ok(Err(ReceiptError::NoTally(s))) if !s.is_terminal() => {
            r.stop(Verdict::NotClosed, ReceiptError::NoTally(s).to_string())
        }
        // The light check cannot prove a failure: the full check can.
        Ok(Err(e @ ReceiptError::NoTally(_))) => r.stop(Verdict::Incomplete, e.to_string()),
        Ok(Err(ReceiptError::Verify(e))) => r.refuted(e),
        Err(SdkError::Verify(VerifyError::MissingFreezeCertificate)) => r.stop(
            Verdict::NotClosed,
            VerifyError::MissingFreezeCertificate.to_string(),
        ),
        Err(e) => r.fetch_failed(e),
    }
}

/// The voter's retained params: canonical, of the requested election, verified.
fn receipt_params(hex_params: &str, id: &ElectionId) -> Result<ElectionParams, String> {
    let s = hex_params.strip_prefix("0x").unwrap_or(hex_params);
    let bytes = hex::decode(s).map_err(|_| "receipt params: hex expected".to_string())?;
    let p = ElectionParams::decode_canonical(&bytes).map_err(|e| format!("receipt params: {e}"))?;
    if p.election_id != *id {
        return Err("receipt params: of another election".into());
    }
    if !p.verified() {
        return Err("the light check exists for verified elections only".into());
    }
    Ok(p)
}
