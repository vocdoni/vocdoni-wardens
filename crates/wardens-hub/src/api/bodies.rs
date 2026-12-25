//! `GET /v1/elections/{id}/bodies/{body_hash}` (SPEC.md "Body route"): a ballot body by its
//! address, from the body store and the in-memory worker handles alone, never from `Db`. Members
//! with a live fetch token keep seats of their own; every other read shares the public seats and
//! rate.
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wardens_protocol::wire::{self, ErrorCode, FETCH_TOKEN_HEADER, parse_hex32};
use wardens_protocol::{ElectionId, WardenId};

use super::{ApiErr, blocking, err, parse_id};
use crate::bodies::{BodyRead, ByteRange, RangeRead};
use crate::metrics::ReadPool;
use crate::{AppState, now_ms};

/// Seats of one member's token in one election; with at most ν members, the election's pool is
/// ν × this.
pub const MEMBER_SEATS: usize = 16;

const UNLOGGED_CACHE: &str = "public, max-age=3600";
const LOGGED_CACHE: &str = "public, max-age=31536000, immutable";
/// Longest `Retry-After` of a rate refusal.
const MAX_RETRY_AFTER: u64 = 30;
/// How long a member's body read keeps the voting-time rate on, so it does not flap between
/// batches.
const MEMBER_HOLD_MS: i64 = 5_000;

/// What a worker tells the route about its election: the committee and when it takes ballots.
#[derive(Default)]
pub struct BodyGate {
    committee: OnceLock<(Vec<WardenId>, i64)>,
    /// End of the close drain (unix ms) while the election is `Ready`, else 0.
    voting_until_ms: AtomicI64,
    /// Ballots are queued, offered or in custody (as of the worker's last queue read).
    queue_busy: AtomicBool,
}

impl BodyGate {
    pub(crate) fn publish(&self, committee: &[WardenId], start_s: u64, until_ms: i64) {
        let start_ms = i64::try_from(start_s.saturating_mul(1000)).unwrap_or(i64::MAX);
        self.committee
            .get_or_init(|| (committee.to_vec(), start_ms));
        self.voting_until_ms.store(until_ms, Ordering::Relaxed);
    }

    pub(crate) fn set_queue_busy(&self, busy: bool) {
        self.queue_busy.store(busy, Ordering::Relaxed);
    }

    pub(crate) fn queue_busy(&self) -> bool {
        self.queue_busy.load(Ordering::Relaxed)
    }

    fn has_member(&self, w: &WardenId) -> bool {
        self.committee.get().is_some_and(|(c, _)| c.contains(w))
    }

    /// True between `start` and the end of the close drain.
    pub(crate) fn voting(&self, now: i64) -> bool {
        self.committee.get().is_some_and(|(_, start)| {
            *start <= now && now < self.voting_until_ms.load(Ordering::Relaxed)
        })
    }
}

/// The route's seats and rate. Public seats are a semaphore; members' seats count per token
/// holder and election; the rate is a hub-wide byte bucket that may go into debt, so a body
/// larger than one second's worth still passes.
pub struct BodySeats {
    public: Arc<Semaphore>,
    members: Arc<Mutex<HashMap<(ElectionId, WardenId), usize>>>,
    /// KiB of complaint and Ready answers being written to each member, per election.
    answers: Arc<Mutex<HashMap<(ElectionId, WardenId), usize>>>,
    rate: Mutex<Bucket>,
    /// When a committee member last read a body (unix ms), 0 for never.
    member_read_ms: AtomicI64,
}

struct Bucket {
    balance: f64,
    at: Instant,
}

impl BodySeats {
    pub fn new(public: usize) -> BodySeats {
        BodySeats {
            public: Arc::new(Semaphore::new(public)),
            members: Default::default(),
            answers: Default::default(),
            rate: Mutex::new(Bucket {
                balance: 1.0,
                at: Instant::now(),
            }),
            member_read_ms: AtomicI64::new(0),
        }
    }

    fn note_member_read(&self, now: i64) {
        self.member_read_ms.store(now, Ordering::Relaxed);
    }

    pub(crate) fn member_read_since(&self, now: i64) -> bool {
        now.saturating_sub(self.member_read_ms.load(Ordering::Relaxed)) < MEMBER_HOLD_MS
    }

    fn member_seat(&self, key: (ElectionId, WardenId)) -> Option<Seat> {
        let mut m = self.members.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.entry(key).or_insert(0);
        if *n >= MEMBER_SEATS {
            return None;
        }
        *n += 1;
        Some(Seat::Member(self.members.clone(), key))
    }

    /// `kib` of `key`'s answer room of `cap` KiB, or `None` if they do not fit.
    pub(super) fn member_answer_room(
        &self,
        key: (ElectionId, WardenId),
        kib: usize,
        cap: usize,
    ) -> Option<MemberRoom> {
        let mut room = MemberRoom {
            used: self.answers.clone(),
            key,
            kib: 0,
        };
        room.grow(kib, cap).then_some(room)
    }

    fn public_seat(&self) -> Option<Seat> {
        self.public
            .clone()
            .try_acquire_owned()
            .ok()
            .map(|_permit| Seat::Public { _permit })
    }

    /// `Err(seconds)` while the bucket is in debt at `rate` bytes/s.
    fn admit(&self, rate: u64) -> Result<(), u64> {
        let mut b = self.rate.lock().unwrap_or_else(|p| p.into_inner());
        let rate = rate.max(1) as f64;
        let now = Instant::now();
        let dt = now.duration_since(b.at).as_secs_f64();
        b.at = now;
        b.balance = (b.balance + rate * dt).min(rate);
        if b.balance > 0.0 {
            return Ok(());
        }
        Err(((-b.balance / rate).ceil() as u64).clamp(1, MAX_RETRY_AFTER))
    }

    fn charge(&self, bytes: usize) {
        let mut b = self.rate.lock().unwrap_or_else(|p| p.into_inner());
        b.balance -= bytes as f64;
    }
}

/// A seat held until the response is written, its client gone or its write deadline passed
/// (`heavy_write_timeout` plus its size at `heavy_write_rate`), so a reader that stops reading
/// does not keep it.
enum Seat {
    Public {
        _permit: OwnedSemaphorePermit,
    },
    Member(
        Arc<Mutex<HashMap<(ElectionId, WardenId), usize>>>,
        (ElectionId, WardenId),
    ),
}

impl Drop for Seat {
    fn drop(&mut self) {
        if let Seat::Member(m, key) = self {
            let mut m = m.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(n) = m.get_mut(key) {
                *n -= 1;
                if *n == 0 {
                    m.remove(key);
                }
            }
        }
    }
}

/// KiB a member's complaint or Ready answer holds in its room until written, as a [`Seat`].
pub(super) struct MemberRoom {
    used: Arc<Mutex<HashMap<(ElectionId, WardenId), usize>>>,
    key: (ElectionId, WardenId),
    kib: usize,
}

impl MemberRoom {
    pub(super) fn kib(&self) -> usize {
        self.kib
    }

    /// Takes `more` KiB if the member's room of `cap` KiB still has them.
    pub(super) fn grow(&mut self, more: usize, cap: usize) -> bool {
        let mut m = self.used.lock().unwrap_or_else(|p| p.into_inner());
        let n = m.entry(self.key).or_insert(0);
        if n.saturating_add(more) > cap {
            if *n == 0 {
                m.remove(&self.key);
            }
            return false;
        }
        *n += more;
        self.kib += more;
        true
    }
}

impl Drop for MemberRoom {
    fn drop(&mut self) {
        let mut m = self.used.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = m.get_mut(&self.key) {
            *n = n.saturating_sub(self.kib);
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// The committee member of `eid` whose live session's fetch token `headers` carry.
pub(super) fn member_of(app: &AppState, eid: &ElectionId, headers: &HeaderMap) -> Option<WardenId> {
    let handle = app.worker(eid)?;
    headers
        .get(FETCH_TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_hex32(v).ok())
        .and_then(|t| app.sessions.member_of_token(&t))
        .filter(|m| handle.body.has_member(m))
}

/// 200 with the bytes (206 with one asked byte range, 416 for one that misses), 410 once the
/// proof is purged, 404 for no such body, 503 over a limit. Every 4xx and 5xx carries
/// `no-store`, so a mirror never caches a miss.
pub(super) async fn get_body(
    State(app): State<AppState>,
    Path((id, hash)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let mut resp = serve(&app, &id, &hash, &headers)
        .await
        .unwrap_or_else(|r| r);
    if resp.status().as_u16() >= 400 {
        resp.headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
}

/// The answer, or the refusal as a response.
type Served = Result<Response, Response>;

fn refusal(e: ApiErr) -> Response {
    e.into_response()
}

async fn serve(app: &AppState, id: &str, hash: &str, headers: &HeaderMap) -> Served {
    let eid = parse_id(id).map_err(refusal)?;
    let hash = parse_hex32(hash).map_err(|_| {
        refusal(err(
            ErrorCode::BadRequest,
            "body hash must be 64 hex digits",
        ))
    })?;
    let member = member_of(app, &eid, headers);
    if member.is_some() {
        app.body_seats.note_member_read(now_ms());
    }
    // A member over its seats takes a public one.
    let member_seat = member.and_then(|m| app.body_seats.member_seat((eid, m)));
    let (seat, limited, served_to) = match member_seat {
        Some(s) => (s, false, member),
        None => {
            let pool = if member.is_some() {
                ReadPool::Member
            } else {
                ReadPool::Public
            };
            let (seat, limited) = public_seat(app, pool)?;
            (seat, limited, None)
        }
    };
    let range = requested_range(headers);
    let bodies = app.bodies.clone();
    let (read, unlogged) = blocking(move || {
        // Before and after the read: a refused body may be unlinked, and leave the set, during it.
        let before = bodies.unlogged(&eid, &hash);
        let read = match range {
            Some(r) => bodies.read_range(&eid, &hash, r)?,
            None => match bodies.read(&eid, &hash)? {
                BodyRead::Present(bytes) => RangeRead::Slice {
                    len: bytes.len() as u64,
                    bytes,
                    first: 0,
                },
                BodyRead::Purged => RangeRead::Purged,
                BodyRead::Missing => RangeRead::Missing,
            },
        };
        let unlogged =
            matches!(read, RangeRead::Slice { .. }) && (before || bodies.unlogged(&eid, &hash));
        std::io::Result::Ok((read, unlogged))
    })
    .await
    .map_err(refusal)?
    .map_err(|e| refusal(err(ErrorCode::Internal, e.to_string())))?;
    match read {
        RangeRead::Slice { bytes, first, len } => {
            let served = bytes.len();
            match served_to {
                Some(m) => app.metrics.egress(&m, served as u64),
                None => app.metrics.egress_public(served as u64),
            }
            if limited {
                app.body_seats.charge(served);
            }
            let cache = if unlogged {
                UNLOGGED_CACHE
            } else {
                LOGGED_CACHE
            };
            let mut resp = Response::new(super::seated_body(app, bytes, seat));
            let h = resp.headers_mut();
            h.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(wire::CONTENT_TYPE),
            );
            h.insert(header::CONTENT_LENGTH, HeaderValue::from(served));
            h.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
            h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if range.is_some() {
                let last = first + served as u64 - 1;
                if let Ok(v) = HeaderValue::from_str(&format!("bytes {first}-{last}/{len}")) {
                    h.insert(header::CONTENT_RANGE, v);
                }
                *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
            }
            Ok(resp)
        }
        RangeRead::Unsatisfiable { len } => {
            let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
            let h = resp.headers_mut();
            if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                h.insert(header::CONTENT_RANGE, v);
            }
            h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            Ok(resp)
        }
        RangeRead::Purged => Ok(StatusCode::GONE.into_response()),
        RangeRead::Missing => Err(refusal(err(ErrorCode::NotFound, "no such body"))),
    }
}

/// The one byte range `headers` ask for, `None` for the whole body: no `Range`, several of
/// them, a malformed one or several ranges in it, and any `If-Range`, since the route names no
/// validator one could match (RFC 9110 "If-Range").
fn requested_range(headers: &HeaderMap) -> Option<ByteRange> {
    if headers.contains_key(header::IF_RANGE) {
        return None;
    }
    let mut all = headers.get_all(header::RANGE).iter();
    let (v, None) = (all.next()?, all.next()) else {
        return None;
    };
    let (unit, spec) = v.to_str().ok()?.trim().split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let num = |s: &str| {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    match spec.split_once('-')? {
        ("", n) => Some(ByteRange::Suffix(num(n)?)),
        (a, "") => Some(ByteRange::From(num(a)?)),
        (a, b) => {
            let (a, b) = (num(a)?, num(b)?);
            (a <= b).then_some(ByteRange::FromTo(a, b))
        }
    }
}

/// A public seat and whether the shared rate applies (while an election takes ballots or drains
/// and custody wants the link: ballots queued or a member read in the last 5 s; else only
/// `--body-read-rate-idle`). `Retry-After` is 1 s over the seats and the time the rate
/// needs to pay off its debt over the rate.
fn public_seat(app: &AppState, pool: ReadPool) -> Result<(Seat, bool), Response> {
    let rate = if app.custody_demand(now_ms()) {
        Some(app.config.body_read_rate)
    } else {
        app.config.body_read_rate_idle
    };
    let refuse = |secs: u64| {
        app.metrics.body_read_rejected(pool);
        let mut resp = refusal(err(ErrorCode::Busy, "body reads are at their limit"));
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(secs));
        resp
    };
    if let Some(rate) = rate {
        app.body_seats.admit(rate).map_err(refuse)?;
    }
    let seat = app.body_seats.public_seat().ok_or_else(|| refuse(1))?;
    Ok((seat, rate.is_some()))
}
