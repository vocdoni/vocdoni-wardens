//! The routes (SPEC.md "Gate"). Each check runs in the order written; a refusal is a
//! [`GateError`]. A consumed solution is not given back on a later refusal.
use std::collections::BTreeSet;
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State as AxState};
use axum::http::HeaderMap;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use csp::{Condition, Denied, Grant, Identity, IssueError, Issuer};
use serde::{Deserialize, Serialize};
use tower_http::cors::CorsLayer;
use wardens_ballot::validator::policy_of;
use wardens_protocol::crypto::UserSigningKey;
use wardens_protocol::params::{
    ElectionParams, Eligibility, compute_election_id, voter_id as voter_id_of,
};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ElectionInfo, ErrorCode};
use wardens_protocol::{ElectionId, VoterId};
use wardens_sdk::SdkError;
use wardens_sdk::gate::{Invitation, MAX_INVITATIONS, signed_email, verify_invitations};
use wardens_sdk::metadata::{Access, validate_metadata};

use crate::challenge;
use crate::error::GateError;
use crate::limits::client_key;
use crate::store::{LIMIT_REACHED, Limit};
use crate::{State, mail};

type Answer<T> = Result<Json<T>, GateError>;

pub(crate) fn router(state: State, cors: Option<CorsLayer>) -> Router {
    let limit = state.limits.max_body_bytes;
    let admitted = Router::new()
        .route("/config", get(config))
        .route("/challenge", get(challenge))
        .route("/csp/credential", post(credential))
        .route("/mail/invitations", post(invitations))
        .layer(middleware::from_fn_with_state(state.clone(), admit));
    // Outside admission: a platform probe has no client header and must not spend a bucket.
    let routes = Router::new()
        .route(
            "/health",
            get(|| async { Json(serde_json::json!({ "status": "ok" })) }),
        )
        .merge(admitted)
        .layer(DefaultBodyLimit::max(limit))
        .with_state(state);
    match cors {
        Some(c) => routes.layer(c),
        None => routes,
    }
}

/// Every route: one token of the client's bucket.
async fn admit(
    AxState(s): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let key = match client_key(peer, req.headers(), s.client_ip_header.as_deref()) {
        Ok(k) => k,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = s.buckets.take(&key) {
        return e.into_response();
    }
    next.run(req).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigView {
    hub: String,
    csp_public_key: String,
    mail: bool,
    limits: serde_json::Value,
}

async fn config(AxState(s): AxState<State>) -> Json<ConfigView> {
    let l = &s.limits;
    Json(ConfigView {
        hub: s.hub_url.clone(),
        csp_public_key: hex::encode(s.csp_pk.as_bytes()),
        mail: s.mailer.is_some(),
        limits: serde_json::json!({
            "maxInvitations": MAX_INVITATIONS,
            "invitationsPerElection": l.invitations_per_election,
            "mailsPerAddress": l.mails_per_address,
            "credentialsPerIpHour": l.credentials_per_ip_hour,
        }),
    })
}

async fn challenge(AxState(s): AxState<State>) -> Answer<challenge::Challenge> {
    let c = challenge::issue(
        &s.hmac_key,
        s.limits.challenge_max_number,
        (s.clock)(),
        &mut wardens_crypto::os_rng(),
    )?;
    Ok(Json(c))
}

/// The solution, checked then consumed; consuming it is the first write.
async fn spend(s: &State, solution: &str) -> Result<(), GateError> {
    let now = (s.clock)();
    let solved = challenge::verify(&s.hmac_key, solution, now)?;
    let store = s.store.clone();
    // A failed or panicked task refuses the request (fail closed).
    let used =
        tokio::task::spawn_blocking(move || store.consume(&solved.challenge, solved.expires, now))
            .await
            .map_err(GateError::store)?;
    match used {
        Ok(true) => Ok(()),
        Ok(false) => Err(GateError::bad(
            "solution_used",
            "the challenge was used already",
        )),
        Err(e) => Err(GateError::store(e)),
    }
}

type JsonBody<T> = Result<Json<T>, axum::extract::rejection::JsonRejection>;

fn json_body<T>(body: JsonBody<T>) -> Result<T, GateError> {
    match body {
        Ok(Json(t)) => Ok(t),
        Err(e) if e.status() == axum::http::StatusCode::PAYLOAD_TOO_LARGE => Err(GateError::new(
            413,
            "body_too_large",
            "request body over the gate's cap",
        )),
        Err(e) => Err(GateError::bad("bad_request", e.body_text())),
    }
}

fn hex32(v: &str, what: &'static str) -> Result<[u8; 32], GateError> {
    let b = hex::decode(v).map_err(|_| GateError::bad("bad_request", format!("{what}: hex")))?;
    b.try_into()
        .map_err(|_| GateError::bad("bad_request", format!("{what}: 32 bytes")))
}

/// The election as the hub serves it, once its params name `eid` (derived from the organizer
/// key and nonce), and it is ready.
async fn ready_election(s: &State, eid: &ElectionId) -> Result<ElectionInfo, GateError> {
    let info = match s.hub.election(eid).await {
        Ok(i) => i,
        Err(SdkError::Api(e)) if e.code == ErrorCode::NotFound => {
            return Err(GateError::new(
                404,
                "election_not_found",
                "no such election",
            ));
        }
        Err(SdkError::Http { status: 404, .. }) => {
            return Err(GateError::new(
                404,
                "election_not_found",
                "no such election",
            ));
        }
        Err(e) => return Err(GateError::hub(e)),
    };
    let p = &info.params;
    if p.election_id != *eid || compute_election_id(&p.organizer_pk, &p.organizer_nonce) != *eid {
        return Err(GateError::bad(
            "wrong_election",
            "the params are not this election's",
        ));
    }
    if info.state != ElectionState::Ready {
        return Err(GateError::new(
            409,
            "election_not_ready",
            "the election is not open",
        ));
    }
    // Its `end` bounds what the gate keeps of it (SPEC.md "Retention"): the organizer signed it,
    // and the gate serves nothing past it, so a swept election is never served again.
    if p.verify_create_sig(&info.organizer_sig).is_err() {
        return Err(GateError::bad(
            "wrong_election",
            "the params are not signed by the organizer",
        ));
    }
    if (s.clock)() > p.end {
        return Err(GateError::new(
            409,
            "election_not_ready",
            "the election is not open",
        ));
    }
    if let Err(e) = s.store.note_election(eid, p.end) {
        return Err(GateError::store(e));
    }
    Ok(info)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CredentialRequest {
    election_id: String,
    voter_id: String,
    solution: String,
}

#[derive(Serialize)]
struct CredentialView {
    credential: String,
}

/// Grants the voter id itself, weight 1: open mode identifies nobody, the challenge only slows.
struct VoterIdGrant;

impl Condition for VoterIdGrant {
    type Proof = VoterId;
    fn check(&self, _: &ElectionId, voter: &VoterId) -> Result<Grant, Denied> {
        Ok(Grant {
            identity: Identity::new(voter.to_vec()),
            weight: 1,
        })
    }
}

async fn credential(
    AxState(s): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: JsonBody<CredentialRequest>,
) -> Answer<CredentialView> {
    let req = json_body(body)?;
    let eid = hex32(&req.election_id, "electionId")?;
    let voter = hex32(&req.voter_id, "voterId")?;
    spend(&s, &req.solution).await?;
    let info = ready_election(&s, &eid).await?;
    let max_voters = match &info.params.eligibility {
        Eligibility::Csp { csp_pk, max_voters } if *csp_pk == s.csp_pk => *max_voters,
        Eligibility::Csp { .. } => {
            return Err(GateError::bad(
                "wrong_csp_key",
                "the election takes another CSP's credentials",
            ));
        }
        Eligibility::Census { .. } => {
            return Err(GateError::bad("not_csp", "the election has a census"));
        }
    };
    let now = (s.clock)();
    let ip = client_key(peer, &headers, s.client_ip_header.as_deref())?;
    let per_ip = Limit {
        key: format!("credentials/ip/{ip}"),
        max: s.limits.credentials_per_ip_hour,
        window: 3600,
    };
    let store = s.store.for_request(per_ip, now);
    let reached = store.reached();
    let issuer = Issuer::new(csp::CspSigningKey::from_seed(&s.csp_seed), store);
    // The hub caps logged voters at max_voters; this cap only bounds the gate's own store.
    let cap = max_voters.saturating_mul(4);
    let issued = tokio::task::spawn_blocking(move || {
        issuer.issue(&VoterIdGrant, &eid, &voter, &voter, Some(cap))
    })
    .await
    .map_err(|e| GateError::new(500, "internal", e.to_string()))?;
    match issued {
        Ok(c) => Ok(Json(CredentialView {
            credential: hex::encode(c.to_bytes()),
        })),
        Err(IssueError::CapReached) => Err(GateError::new(
            409,
            "cap_reached",
            "the gate issued as many credentials as this election allows",
        )),
        Err(IssueError::Store(e)) if e.0 == LIMIT_REACHED => {
            let wait = reached
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .as_ref()
                .and_then(|r| r.retry_after)
                .unwrap_or(3600);
            Err(GateError::limit(
                "credential_limit",
                "too many new credentials from this address",
                wait,
            ))
        }
        Err(IssueError::Store(e)) => Err(GateError::store(e)),
        Err(e) => Err(GateError::new(500, "internal", e.to_string())),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationJson {
    email: String,
    seed: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InvitationsRequest {
    election_id: String,
    solution: String,
    invitations: Vec<InvitationJson>,
    signature: String,
}

#[derive(Serialize)]
pub struct InvitationResult {
    email: String,
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct InvitationsView {
    results: Vec<InvitationResult>,
}

/// The address as signed (trimmed, ASCII lowercase), refused unless it has one `@` with text on
/// both sides, at most 254 bytes and no control or whitespace character.
pub fn address(raw: &str) -> Option<String> {
    let a = signed_email(raw);
    let ok = !a.is_empty()
        && a.len() <= 254
        && !a.chars().any(|c| c.is_control() || c.is_whitespace())
        && matches!(a.split_once('@'), Some((l, d)) if !l.is_empty() && !d.is_empty() && !d.contains('@'));
    ok.then_some(a)
}

async fn invitations(
    AxState(s): AxState<State>,
    body: JsonBody<InvitationsRequest>,
) -> Answer<InvitationsView> {
    let req = json_body(body)?;
    let eid = hex32(&req.election_id, "electionId")?;
    let Some(mailer) = s.mailer.as_ref() else {
        return Err(GateError::new(
            503,
            "mail_disabled",
            "this gate sends no mail",
        ));
    };
    spend(&s, &req.solution).await?;
    let n = req.invitations.len();
    if n == 0 || n > MAX_INVITATIONS {
        return Err(GateError::bad(
            "too_many_invitations",
            "1 to 50 invitations",
        ));
    }
    let info = ready_election(&s, &eid).await?;
    let p: &ElectionParams = &info.params;
    match p.eligibility {
        Eligibility::Census { size, .. } if size as usize <= MAX_INVITATIONS => {}
        Eligibility::Census { .. } => {
            return Err(GateError::bad(
                "census_too_large",
                "a mailed census holds at most 50 voters",
            ));
        }
        Eligibility::Csp { .. } => {
            return Err(GateError::bad("not_email_access", "a CSP election"));
        }
    }
    let list = (req.invitations.iter())
        .map(|i| {
            Ok(Invitation {
                email: i.email.clone(),
                seed: hex32(&i.seed, "seed")?,
            })
        })
        .collect::<Result<Vec<_>, GateError>>()?;
    let sig = hex::decode(&req.signature)
        .map_err(|_| GateError::bad("bad_signature", "signature: hex"))?;
    verify_invitations(&p.organizer_pk, &eid, &list, &sig)
        .map_err(|_| GateError::bad("bad_signature", "not the organizer's signature"))?;
    let doc = match s.hub.metadata(&eid).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            return Err(GateError::bad(
                "not_email_access",
                "the election has no description",
            ));
        }
        Err(e) => return Err(GateError::hub(e)),
    };
    // The layout is read against the hub-served policy only once it is bound to the signed params.
    let policy = match s.hub.policy(&eid).await {
        Ok(Some(b)) => {
            policy_of(p, &b).map_err(|_| GateError::hub("the served policy is not the params'"))?
        }
        Ok(None) => return Err(GateError::hub("the hub serves no ballot policy")),
        Err(e) => return Err(GateError::hub(e)),
    };
    let (meta, _) = validate_metadata(&doc, &policy)
        .map_err(|e| GateError::bad("not_email_access", format!("description: {e}")))?;
    if meta.access != Access::Email {
        return Err(GateError::bad(
            "not_email_access",
            "the election is not mailed",
        ));
    }
    let mut seen = BTreeSet::new();
    let mut addresses = Vec::with_capacity(n);
    for i in &list {
        let a = address(&i.email)
            .ok_or_else(|| GateError::bad("bad_address", "an address is not valid"))?;
        if !seen.insert(a.clone()) {
            return Err(GateError::bad(
                "duplicate_address",
                "an address is listed twice",
            ));
        }
        addresses.push(a);
    }
    let census = s.hub.census(&eid).await.map_err(GateError::hub)?;
    p.check_census(&census)
        .map_err(|_| GateError::hub("the served census is not the params'"))?;
    let voters: BTreeSet<VoterId> = census.iter().map(|e| e.voter_id).collect();
    for i in &list {
        let pk = UserSigningKey::from_seed(&i.seed).public_key();
        if !voters.contains(&voter_id_of(pk.as_bytes())) {
            return Err(GateError::bad(
                "not_in_census",
                "a seed's voter is not in the census",
            ));
        }
    }
    let closes = format_close(p.end);
    let mut results = Vec::with_capacity(n);
    for (i, email) in list.iter().zip(addresses) {
        let now = (s.clock)();
        let e = hex::encode(eid);
        let (y, m, _) = civil_date(now / 86_400);
        let l = &s.limits;
        let limits = [
            Limit {
                key: format!("mail/election/{e}"),
                max: l.invitations_per_election,
                window: 0,
            },
            Limit {
                key: format!("mail/address/{e}/{}", address_hash(&email)),
                max: l.mails_per_address,
                window: 0,
            },
            Limit {
                key: "mail/day".into(),
                max: l.mails_per_day,
                window: 86_400,
            },
            // The calendar month is in the key: months differ in length.
            Limit {
                key: format!("mail/month/{y:04}-{m:02}"),
                max: l.mails_per_month,
                window: 0,
            },
        ];
        let store = s.store.clone();
        let taken = tokio::task::spawn_blocking(move || store.take(&limits, now))
            .await
            .map_err(GateError::store)?;
        match taken {
            Err(e) => return Err(GateError::store(e)),
            Ok(Err(_)) => results.push(InvitationResult {
                email,
                status: "limit",
                error: None,
            }),
            Ok(Ok(())) => {
                let link = format!(
                    "{}/vote/{}#{}",
                    s.vote_url,
                    hex::encode(eid),
                    hex::encode(i.seed)
                );
                let text = mail::invitation_text(&meta.title, &link, &closes, &s.abuse_contact);
                let subject = mail::invitation_subject(&meta.title);
                match mailer.send(&email, &subject, &text).await {
                    Ok(()) => results.push(InvitationResult {
                        email,
                        status: "sent",
                        error: None,
                    }),
                    Err(e) => {
                        tracing::warn!(error = %e, "an invitation was not sent");
                        results.push(InvitationResult {
                            email,
                            status: "failed",
                            error: Some(e),
                        });
                    }
                }
            }
        }
    }
    Ok(Json(InvitationsView { results }))
}

/// The counter key of an address: its hash, so `gate.db` keeps no address in clear.
fn address_hash(email: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(email.to_lowercase().as_bytes()))
}

/// Year, month and day of a day count since 1970-01-01 (H. Hinnant's civil_from_days).
pub(crate) fn civil_date(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let d = doy - (153 * mp + 2) / 5 + 1;
    (yoe + era * 400 + u64::from(m <= 2), m, d)
}

/// Unix seconds as "18 December 2026, 14:30" (UTC).
fn format_close(secs: u64) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let (y, m, d) = civil_date(secs / 86_400);
    let rem = secs % 86_400;
    format!(
        "{d} {} {y}, {:02}:{:02}",
        MONTHS.get(m as usize - 1).unwrap_or(&"?"),
        rem / 3_600,
        rem % 3_600 / 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_signed_trimmed_and_lowercased_with_one_at() {
        assert_eq!(
            address(" Ana@Example.ORG ").as_deref(),
            Some("ana@example.org")
        );
        for bad in [
            "",
            "ana",
            "@x.org",
            "ana@",
            "a@b@c",
            "a b@c.org",
            "a\u{7f}@c.org",
            "a\u{a0}@c.org",
        ] {
            assert_eq!(address(bad), None, "{bad:?}");
        }
        assert_eq!(address(&format!("{}@x.org", "a".repeat(249))), None);
        assert!(address(&format!("{}@x.org", "a".repeat(248))).is_some());
    }

    #[test]
    fn months_are_calendar_months() {
        assert_eq!(civil_date(0), (1970, 1, 1));
        assert_eq!(civil_date(1_800_000_000 / 86_400), (2027, 1, 15));
        assert_eq!(civil_date(951_782_400 / 86_400), (2000, 2, 29));
    }

    #[test]
    fn the_close_time_is_formatted_in_utc() {
        assert_eq!(format_close(0), "1 January 1970, 00:00");
        assert_eq!(
            format_close(951_782_400 + 86_399),
            "29 February 2000, 23:59"
        );
        assert_eq!(format_close(1_800_000_000), "15 January 2027, 08:00");
    }
}
