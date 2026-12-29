//! A scripted warden: a tokio-tungstenite client speaking the wire protocol with a real
//! `WardenSigningKey`. It answers the ceremony, fetches the bodies an offer names from the
//! hub's body route with its fetch token, acks (or not, or `BodiesMissing`), reports announced
//! bodies (`EnvelopesChecked`, failures scripted per digest), sends an empty Ready at the close,
//! acks the freeze and publishes under its certificate a real aggregate (or a tampered one, an
//! abstain, or nothing).
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use wardens_crypto::lattice::{Matrix, OpeningSum};
use wardens_crypto::{Fp, KemDecapsKey, KemSeed, WardenSigningKey, os_rng};
use wardens_protocol::batch::{CustodyAck, CustodyNack};
use wardens_protocol::ceremony::WardenElectionKey;
use wardens_protocol::complaint::Ready;
use wardens_protocol::freeze::{FreezeAck, counted_set_digest};
use wardens_protocol::package::{check_share, parse_package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::session::answer_challenge;
use wardens_protocol::tally::{
    Abstain, ExclusionSet, LoggedPackage, PartialResult, counted_set, partial_body,
};
use wardens_protocol::wire::{ErrorCode, Frame, HubToWarden, WardenToHub, decode, encode};
use wardens_protocol::{Digest, ElectionId, WardenId};

pub const INITIATED: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tally {
    Partial,
    /// A validly signed partial with `sums[0] + 1`: it does not open the commitment sum.
    Tampered,
    /// A validly signed, opening aggregate over the counted set without its first package.
    OtherSet,
    Abstain,
    Silent,
}

/// How an ack is spoiled, to test that the hub ignores it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AckTamper {
    #[default]
    None,
    /// Signed over another `D_b`.
    WrongDb,
    /// Signed with this warden's key under another committee index.
    OtherIndex,
    /// A broken signature.
    BadSig,
}

#[derive(Clone, Debug)]
pub struct Behavior {
    pub ceremony: bool,
    pub ack: bool,
    pub ack_delay: Duration,
    /// Answers `TallyStart` with its Ready.
    pub ready: bool,
    /// Acks the freeze request (and then publishes per `tally` under its certificate).
    pub freeze_ack: bool,
    /// The packages its Ready lists, each with its complaint's digest (the test uploads the
    /// complaint).
    pub ready_entries: Vec<wardens_protocol::complaint::ReadyEntry>,
    pub tally: Tally,
    /// NACKs an offer holding any of these packages (listing those present) instead of acking.
    pub nack: Vec<Digest>,
    /// Lists only the first of them in each NACK.
    pub nack_one_at_a_time: bool,
    /// NACKs every offer, listing a package that is not in it.
    pub nack_bogus: bool,
    /// Listed in every NACK besides the packages of the offer.
    pub nack_extra: Vec<Digest>,
    /// Answers nothing to an offer holding any of these packages.
    pub silent_for: Vec<Digest>,
    /// Refuses an offer holding any of these packages with an `Error`, as a stock warden
    /// refuses one whose package fails its checks.
    pub refuse_for: Vec<Digest>,
    /// Answers every offer with an `Error` of this code, as a warden that fails.
    pub offer_error: Option<wardens_protocol::wire::ErrorCode>,
    pub ack_tamper: AckTamper,
    /// Fetches each offered body it does not hold before it answers; one it cannot fetch, or
    /// that fails its address or digest, is answered `BodiesMissing`.
    pub fetch_bodies: bool,
    /// Answers an offer holding any of these packages `BodiesMissing`, naming those present.
    pub bodies_missing: Vec<Digest>,
    /// Answers each announcement with `EnvelopesChecked`, after fetching its bodies.
    pub check_announced: bool,
    /// Announced packages reported failed with this code instead of fetched.
    pub check_failed: Vec<(Digest, ErrorCode)>,
}

impl Default for Behavior {
    fn default() -> Self {
        Behavior {
            ceremony: true,
            ack: true,
            ack_delay: Duration::ZERO,
            ready: true,
            freeze_ack: true,
            ready_entries: Vec::new(),
            tally: Tally::Partial,
            nack: Vec::new(),
            nack_one_at_a_time: false,
            nack_bogus: false,
            nack_extra: Vec::new(),
            silent_for: Vec::new(),
            refuse_for: Vec::new(),
            offer_error: None,
            ack_tamper: AckTamper::None,
            fetch_bodies: true,
            bodies_missing: Vec::new(),
            check_announced: true,
            check_failed: Vec::new(),
        }
    }
}

/// Package digests, each with this warden's own ciphertext.
type Held = Vec<(Digest, Vec<u8>)>;

struct Elec {
    params: ElectionParams,
    index: u8,
    seed: KemSeed,
    matrix: Matrix,
    key: WardenElectionKey,
    /// The `X` of the acked freeze request.
    frozen: Option<ExclusionSet>,
    /// Offered packages, by batch.
    pending: BTreeMap<u32, (Digest, Held)>,
    committed: BTreeMap<u32, Held>,
}

struct Shared {
    sk: WardenSigningKey,
    id: WardenId,
    behavior: Mutex<Behavior>,
    elections: Mutex<HashMap<ElectionId, Elec>>,
    /// Public-form packages of the bodies fetched, by package digest.
    packages: Mutex<HashMap<Digest, Vec<u8>>>,
    /// The hub and this connection's fetch token.
    hub: Mutex<Option<(SocketAddr, [u8; 32])>>,
    /// Every `EnvelopesAvailable` received: election, `first_seq` and items.
    announced: Mutex<Vec<Announcement>>,
    http: reqwest::Client,
}

/// One `EnvelopesAvailable`: election, `first_seq` and items.
pub type Announcement = (ElectionId, u64, Vec<(Digest, Digest, u32, u64)>);

struct Conn {
    out: mpsc::UnboundedSender<Frame<WardenToHub>>,
    replies: Arc<Mutex<HashMap<u64, oneshot::Sender<HubToWarden>>>>,
    closed: watch::Receiver<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Conn {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

pub struct FakeWarden {
    pub i: usize,
    pub id: WardenId,
    shared: Arc<Shared>,
    push_tx: mpsc::UnboundedSender<HubToWarden>,
    push_rx: mpsc::UnboundedReceiver<HubToWarden>,
    next_id: AtomicU64,
    conn: Option<Conn>,
}

/// Unlimited message and frame sizes (custody offers can be large).
pub fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(None)
        .max_frame_size(None)
}

impl FakeWarden {
    /// Connects warden `i` (see `common::warden_sk`) and completes the session handshake.
    pub async fn connect(addr: SocketAddr, i: usize) -> FakeWarden {
        let sk = super::warden_sk(i);
        let id = super::wid(i);
        let (push_tx, push_rx) = mpsc::unbounded_channel();
        let mut w = FakeWarden {
            i,
            id,
            shared: Arc::new(Shared {
                sk,
                id,
                behavior: Mutex::new(Behavior::default()),
                elections: Mutex::new(HashMap::new()),
                packages: Mutex::default(),
                hub: Mutex::default(),
                announced: Mutex::default(),
                http: reqwest::Client::new(),
            }),
            push_tx,
            push_rx,
            next_id: AtomicU64::new(1),
            conn: None,
        };
        w.reconnect(addr).await;
        w
    }

    pub fn set_behavior(&self, f: impl FnOnce(&mut Behavior)) {
        f(&mut self.shared.behavior.lock().unwrap());
    }

    /// Drops the current connection (if any) and opens a new authenticated one.
    pub async fn reconnect(&mut self, addr: SocketAddr) {
        self.conn = None;
        let url = format!("ws://{addr}{}", wardens_protocol::wire::routes::SESSION);
        let (ws, _) = tokio_tungstenite::connect_async_with_config(url, Some(ws_config()), false)
            .await
            .unwrap();
        let (mut sink, mut stream) = ws.split();
        let challenge = match next_frame(&mut stream).await {
            Some(Frame {
                id: 0,
                msg: HubToWarden::Challenge { challenge, .. },
            }) => challenge,
            other => panic!("expected challenge, got {other:?}"),
        };
        let shared = self.shared.clone();
        let (slh_pk, sig) = tokio::task::spawn_blocking(move || {
            answer_challenge(&challenge, &shared.sk, &mut os_rng()).unwrap()
        })
        .await
        .unwrap();
        let auth = Frame {
            id: 0,
            msg: WardenToHub::SessionAuth {
                slh_pk,
                sig,
                protocol: wardens_protocol::wire::PROTOCOL_VERSION,
            },
        };
        sink.send(Message::Binary(encode(&auth).unwrap().into()))
            .await
            .unwrap();
        match next_frame(&mut stream).await {
            Some(Frame {
                id: 0,
                msg:
                    HubToWarden::SessionAccepted {
                        warden_id,
                        fetch_token,
                    },
            }) => {
                assert_eq!(warden_id, self.id);
                *self.shared.hub.lock().unwrap() = Some((addr, fetch_token));
            }
            other => panic!("expected SessionAccepted, got {other:?}"),
        }

        let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Frame<WardenToHub>>();
        let (job_tx, mut job_rx) = mpsc::unbounded_channel::<(u64, HubToWarden)>();
        let replies: Arc<Mutex<HashMap<u64, oneshot::Sender<HubToWarden>>>> = Arc::default();
        let (closed_tx, closed_rx) = watch::channel(false);

        let writer = tokio::spawn(async move {
            while let Some(f) = out_rx.recv().await {
                if sink
                    .send(Message::Binary(encode(&f).unwrap().into()))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        let push_tx = self.push_tx.clone();
        let r2 = replies.clone();
        let obs = self.shared.clone();
        let reader = tokio::spawn(async move {
            // A push over CHUNK_BYTES (a large custody offer) arrives in chunks.
            let mut chunks = wardens_protocol::transfer::Reassembler::default();
            while let Some(msg) = stream.next().await {
                let Ok(Message::Binary(b)) = msg else {
                    if matches!(msg, Ok(Message::Ping(_) | Message::Pong(_))) {
                        continue;
                    }
                    break;
                };
                let Ok(Frame { id, msg }) = decode::<Frame<HubToWarden>>(&b) else {
                    break;
                };
                let msg = match msg {
                    HubToWarden::Chunk(c) => match chunks.push(id, c) {
                        Ok(None) => continue,
                        Ok(Some((whole, digest))) => {
                            match wardens_protocol::transfer::finish::<HubToWarden>(&whole, &digest)
                            {
                                Ok(m) => m,
                                Err(_) => break,
                            }
                        }
                        Err(_) => break,
                    },
                    m => m,
                };
                if id & INITIATED != 0 {
                    if let Some(tx) = r2.lock().unwrap().remove(&id) {
                        let _ = tx.send(msg);
                    }
                    continue;
                }
                let _ = push_tx.send(msg.clone());
                observe(&obs, &msg);
                let _ = job_tx.send((id, msg));
            }
            let _ = closed_tx.send(true);
        });
        let shared = self.shared.clone();
        let out = out_tx.clone();
        let handler = tokio::spawn(async move {
            // Ids of its own `EnvelopesChecked`, apart from those of `send_initiated`.
            let mut checked_id = INITIATED | 1 << 40;
            while let Some((id, msg)) = job_rx.recv().await {
                let mut missing = Vec::new();
                if let HubToWarden::CustodyOffer {
                    election_id,
                    digests,
                    body_hashes,
                    ..
                } = &msg
                {
                    let delay = shared.behavior.lock().unwrap().ack_delay;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    if shared.behavior.lock().unwrap().fetch_bodies {
                        let items = digests.iter().copied().zip(body_hashes.iter().copied());
                        missing = fetch(&shared, election_id, items).await;
                    }
                }
                if let HubToWarden::EnvelopesAvailable {
                    election_id, items, ..
                } = &msg
                    && let Some(report) = check(&shared, election_id, items).await
                {
                    checked_id += 1;
                    let _ = out.send(Frame {
                        id: checked_id,
                        msg: report,
                    });
                }
                let s = shared.clone();
                let reply = tokio::task::spawn_blocking(move || handle(&s, msg, missing))
                    .await
                    .unwrap();
                if let Some(reply) = reply {
                    let _ = out.send(Frame { id, msg: reply });
                }
            }
        });
        self.conn = Some(Conn {
            out: out_tx,
            replies,
            closed: closed_rx,
            tasks: vec![writer, reader, handler],
        });
    }

    pub fn disconnect(&mut self) {
        self.conn = None;
    }

    /// Sends a warden-initiated frame (bit 63 id) and waits for the hub's `Ok`/`Error`.
    pub async fn send_initiated(&self, msg: WardenToHub) -> Option<HubToWarden> {
        let conn = self.conn.as_ref()?;
        let id = INITIATED | self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        conn.replies.lock().unwrap().insert(id, tx);
        conn.out.send(Frame { id, msg }).ok()?;
        tokio::time::timeout(super::sc(Duration::from_secs(20)), rx)
            .await
            .ok()?
            .ok()
    }

    /// The hub's answer to warden-initiated frame `id` (sent with `send_raw`).
    pub fn reply_for(&self, id: u64) -> Option<oneshot::Receiver<HubToWarden>> {
        let (tx, rx) = oneshot::channel();
        self.conn.as_ref()?.replies.lock().unwrap().insert(id, tx);
        Some(rx)
    }

    /// Sends a raw frame (any id).
    pub fn send_raw(&self, frame: Frame<WardenToHub>) {
        if let Some(c) = &self.conn {
            let _ = c.out.send(frame);
        }
    }

    /// Next push matching `pred` (earlier non-matching pushes are discarded).
    pub async fn wait_push(
        &mut self,
        timeout: Duration,
        pred: impl Fn(&HubToWarden) -> bool,
    ) -> Option<HubToWarden> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let m = tokio::time::timeout_at(deadline, self.push_rx.recv())
                .await
                .ok()??;
            if pred(&m) {
                return Some(m);
            }
        }
    }

    /// Every push received so far, without waiting.
    pub fn drain_pushes(&mut self) -> Vec<HubToWarden> {
        let mut v = Vec::new();
        while let Ok(m) = self.push_rx.try_recv() {
            v.push(m);
        }
        v
    }

    /// True once the hub closed this connection (within `timeout`).
    pub async fn wait_closed(&self, timeout: Duration) -> bool {
        let Some(c) = &self.conn else { return true };
        let mut rx = c.closed.clone();
        tokio::time::timeout(timeout, rx.wait_for(|c| *c))
            .await
            .is_ok()
    }

    /// The warden's stored election key for `eid`.
    pub fn key(&self, eid: &ElectionId) -> Option<WardenElectionKey> {
        self.shared
            .elections
            .lock()
            .unwrap()
            .get(eid)
            .map(|e| e.key.clone())
    }

    pub fn sk(&self) -> &WardenSigningKey {
        &self.shared.sk
    }

    /// The fetch token of the current connection's `SessionAccepted`.
    pub fn fetch_token(&self) -> [u8; 32] {
        self.shared
            .hub
            .lock()
            .unwrap()
            .map(|h| h.1)
            .unwrap_or_default()
    }

    /// Every announcement received so far.
    pub fn announced(&self) -> Vec<Announcement> {
        self.shared.announced.lock().unwrap().clone()
    }

    /// Sends an `EnvelopesChecked` of its own and waits for the hub's answer.
    pub async fn send_checked(
        &self,
        election_id: ElectionId,
        verified: Vec<Digest>,
        failed: Vec<(Digest, ErrorCode)>,
    ) -> Option<HubToWarden> {
        self.send_initiated(WardenToHub::EnvelopesChecked {
            election_id,
            verified,
            failed,
        })
        .await
    }

    /// A freshly signed tally message of kind `t` over `set`, as this warden would publish it.
    pub fn tally_msg(&self, set: &ExclusionSet, t: Tally) -> Option<WardenToHub> {
        let els = self.shared.elections.lock().unwrap();
        tally(&self.shared, els.get(&set.election_id)?, set, t)
    }
}

async fn next_frame<S>(stream: &mut S) -> Option<Frame<HubToWarden>>
where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let m = tokio::time::timeout(super::sc(Duration::from_secs(10)), stream.next())
        .await
        .ok()??
        .ok()?;
    match m {
        Message::Binary(b) => decode(&b).ok(),
        _ => None,
    }
}

/// The hub's body at `hash` with this connection's fetch token, if it opens and holds package
/// `digest`; its package is kept.
async fn fetch_one(s: &Shared, eid: &ElectionId, digest: &Digest, hash: &Digest) -> bool {
    if s.packages.lock().unwrap().contains_key(digest) {
        return true;
    }
    let Some((addr, token)) = *s.hub.lock().unwrap() else {
        return false;
    };
    let url = format!(
        "http://{addr}{}",
        wardens_protocol::wire::routes::body(eid, hash)
    );
    let r = s
        .http
        .get(url)
        .header(
            wardens_protocol::wire::FETCH_TOKEN_HEADER,
            wardens_protocol::wire::hex32(&token),
        )
        .send()
        .await;
    let Some(r) = r.ok().filter(|r| r.status() == 200) else {
        return false;
    };
    let Ok(bytes) = r.bytes().await else {
        return false;
    };
    match wardens_protocol::body::open_body(&bytes, hash, None, usize::MAX) {
        Ok(env) if pkg_digest(&env.package) == *digest => {
            s.packages.lock().unwrap().insert(*digest, env.package);
            true
        }
        _ => false,
    }
}

/// Fetches the bodies of `items` (`(package digest, body_hash)`); returns the digests it could
/// not get.
async fn fetch(
    s: &Shared,
    eid: &ElectionId,
    items: impl Iterator<Item = (Digest, Digest)>,
) -> Vec<Digest> {
    let mut missing = Vec::new();
    for (d, h) in items {
        if !fetch_one(s, eid, &d, &h).await {
            missing.push(d);
        }
    }
    missing
}

/// The report of an announcement: each item fetched and verified, or failed with its scripted
/// code (`Unavailable` when its body cannot be fetched).
async fn check(
    s: &Shared,
    eid: &ElectionId,
    items: &[(Digest, Digest, u32, u64)],
) -> Option<WardenToHub> {
    let b = s.behavior.lock().unwrap().clone();
    if !b.check_announced {
        return None;
    }
    let (mut verified, mut failed) = (Vec::new(), Vec::new());
    for (d, h, _, _) in items {
        if let Some((_, code)) = b.check_failed.iter().find(|(f, _)| f == d) {
            failed.push((*d, *code));
        } else if fetch_one(s, eid, d, h).await {
            verified.push(*d);
        } else {
            failed.push((*d, ErrorCode::Unavailable));
        }
    }
    Some(WardenToHub::EnvelopesChecked {
        election_id: *eid,
        verified,
        failed,
    })
}

/// Storage side effects of a push, applied in arrival order by the reader (so a slow signature
/// never delays them): offered packages become pending, `BatchCommitted` commits them.
fn observe(s: &Shared, msg: &HubToWarden) {
    if let HubToWarden::EnvelopesAvailable {
        election_id,
        first_seq,
        items,
    } = msg
    {
        s.announced
            .lock()
            .unwrap()
            .push((*election_id, *first_seq, items.clone()));
    }
    let mut els = s.elections.lock().unwrap();
    match msg {
        HubToWarden::CustodyOffer {
            election_id,
            batch_no,
            d_b,
            digests,
            cts,
            ..
        } => {
            if let Some(e) = els.get_mut(election_id) {
                let packages = digests.iter().copied().zip(cts.iter().cloned()).collect();
                e.pending.insert(*batch_no, (*d_b, packages));
            }
        }
        HubToWarden::BatchCommitted {
            election_id,
            batch_no,
            d_b,
            ..
        } => {
            if let Some(e) = els.get_mut(election_id)
                && let Some((pd, pkgs)) = e.pending.remove(batch_no)
                && pd == *d_b
            {
                e.committed.insert(*batch_no, pkgs);
            }
        }
        _ => {}
    }
}

/// The scripted reaction to one push (runs on the blocking pool: it signs). `missing`: the
/// offered packages whose body it could not fetch.
fn handle(s: &Shared, msg: HubToWarden, missing: Vec<Digest>) -> Option<WardenToHub> {
    let b = s.behavior.lock().unwrap().clone();
    let mut rng = os_rng();
    match msg {
        HubToWarden::KeyCeremonyRequest { params, .. } => {
            if !b.ceremony {
                return None;
            }
            let mut els = s.elections.lock().unwrap();
            if let Some(e) = els.get(&params.election_id) {
                return Some(WardenToHub::ElectionKey(e.key.clone()));
            }
            let index = params.index_of(&s.id)?;
            let seed = KemSeed::generate(&mut rng);
            let key = WardenElectionKey::create(&params, index, &seed, &s.sk, &mut rng).unwrap();
            let matrix = Matrix::for_election(&params.election_id).unwrap();
            els.insert(
                params.election_id,
                Elec {
                    params,
                    index,
                    seed,
                    matrix,
                    key: key.clone(),
                    frozen: None,
                    pending: BTreeMap::new(),
                    committed: BTreeMap::new(),
                },
            );
            Some(WardenToHub::ElectionKey(key))
        }
        HubToWarden::CustodyOffer {
            election_id,
            batch_no,
            prev_head,
            d_b,
            digests,
            body_hashes,
            cts,
        } => {
            let (index, k) = {
                let els = s.elections.lock().unwrap();
                (els.get(&election_id)?.index, digests.len() as u32)
            };
            // Digest-only: the counts and `D_b` over the digests are checked first.
            if body_hashes.len() != digests.len()
                || cts.len() != digests.len()
                || wardens_protocol::batch::batch_digest(&election_id, &digests) != d_b
            {
                return Some(WardenToHub::Error {
                    code: ErrorCode::BadRequest,
                    detail: "offer counts or D_b do not match its digests".into(),
                });
            }
            if let Some(code) = b.offer_error {
                return Some(WardenToHub::Error {
                    code,
                    detail: "the warden failed".into(),
                });
            }
            let mut absent: Vec<Digest> = missing;
            absent.extend(digests.iter().filter(|d| b.bodies_missing.contains(d)));
            if !absent.is_empty() {
                return Some(WardenToHub::BodiesMissing {
                    election_id,
                    batch_no,
                    d_b,
                    digests: absent,
                });
            }
            if digests.iter().any(|d| b.refuse_for.contains(d)) {
                return Some(WardenToHub::Error {
                    code: wardens_protocol::wire::ErrorCode::BatchRejected,
                    detail: "a package of the offer fails its checks".into(),
                });
            }
            let mut bad: Vec<Digest> = digests
                .iter()
                .copied()
                .filter(|d| b.nack.contains(d))
                .collect();
            if b.nack_one_at_a_time {
                bad.truncate(1);
            }
            if b.nack_bogus {
                bad = vec![[0xEE; 32]];
            }
            if !bad.is_empty() {
                bad.extend(&b.nack_extra);
            }
            if !bad.is_empty() {
                let nack = CustodyNack::create(
                    election_id,
                    batch_no,
                    prev_head,
                    d_b,
                    index,
                    bad,
                    &s.sk,
                    &mut rng,
                )
                .unwrap();
                return Some(WardenToHub::CustodyNack(nack));
            }
            if !b.ack || digests.iter().any(|d| b.silent_for.contains(d)) {
                return None;
            }
            let (mut d_b, mut index) = (d_b, index);
            match b.ack_tamper {
                AckTamper::WrongDb => d_b[0] ^= 1,
                AckTamper::OtherIndex => index = index % 4 + 1,
                _ => {}
            }
            let mut ack = CustodyAck::create(
                election_id,
                batch_no,
                prev_head,
                d_b,
                k,
                index,
                &s.sk,
                &mut rng,
            )
            .unwrap();
            if b.ack_tamper == AckTamper::BadSig {
                ack.sig[0] ^= 1;
            }
            Some(WardenToHub::CustodyAck(ack))
        }
        HubToWarden::BatchCommitted { .. } => Some(WardenToHub::Ok),
        HubToWarden::TallyStart { manifest, .. } => {
            let index = s
                .elections
                .lock()
                .unwrap()
                .get(&manifest.election_id)?
                .index;
            if !b.ready {
                return None;
            }
            let r =
                Ready::create(&manifest, index, b.ready_entries.clone(), &s.sk, &mut rng).unwrap();
            Some(WardenToHub::Ready(r))
        }
        HubToWarden::FreezeRequest { request } if b.freeze_ack => {
            let mut els = s.elections.lock().unwrap();
            let e = els.get_mut(&request.set.election_id)?;
            e.frozen = Some(request.set.clone());
            let ack = FreezeAck::create(request.freeze(), e.index, &s.sk, &mut rng).unwrap();
            Some(WardenToHub::FreezeAck(ack))
        }
        HubToWarden::FreezeCertificate { certificate } => {
            let els = s.elections.lock().unwrap();
            let e = els.get(&certificate.freeze.election_id)?;
            tally(s, e, e.frozen.as_ref()?, b.tally)
        }
        HubToWarden::Finished { .. } | HubToWarden::ElectionFailed { .. } => Some(WardenToHub::Ok),
        _ => None,
    }
}

/// The tally message of `t` over the frozen `set`.
fn tally(s: &Shared, e: &Elec, set: &ExclusionSet, t: Tally) -> Option<WardenToHub> {
    let mut rng = os_rng();
    if t == Tally::Abstain {
        let a = Abstain::create(
            set.election_id,
            e.index,
            set.manifest_head,
            set.exclusion_digest,
            &s.sk,
            &mut rng,
        )
        .unwrap();
        return Some(WardenToHub::Abstain(a));
    }
    if t == Tally::Silent {
        return None;
    }
    let (counted, sum) = aggregate(s, e, &set.as_set(), t == Tally::OtherSet)?;
    let mut p = PartialResult::create(
        set.election_id,
        e.index,
        set.manifest_head,
        set.exclusion_digest,
        counted,
        &sum,
        &s.sk,
        &mut rng,
    )
    .unwrap();
    if t == Tally::Tampered {
        let mut sums: Vec<Fp> = p.field_sums(&e.params).unwrap();
        sums[0] += Fp::ONE;
        p.sums = sums.iter().map(|f| f.value()).collect();
        let body = partial_body(
            &p.election_id,
            p.index,
            &p.manifest_head,
            &p.exclusion_digest,
            &p.counted_set_digest,
            &sums,
            &p.randomness,
        );
        p.sig =
            s.sk.sign(wardens_protocol::tags::sig::PARTIAL, &body, &mut rng)
                .unwrap();
    }
    Some(WardenToHub::PartialResult(p))
}

/// The counted-set digest and the opening sum over `C = select_counted(log, X)` of the committed
/// batches, or over `C` without its first package (`drop_first`).
fn aggregate(
    s: &Shared,
    e: &Elec,
    excluded: &std::collections::BTreeSet<Digest>,
    drop_first: bool,
) -> Option<(Digest, OpeningSum)> {
    let mut log = Vec::new();
    let mut by_digest = HashMap::new();
    let fetched = s.packages.lock().unwrap();
    for (bn, pkgs) in &e.committed {
        for (pos, (d, ct)) in pkgs.iter().enumerate() {
            let pkg = parse_package(&e.params, fetched.get(d)?).ok()?;
            let d = pkg.digest();
            log.push(LoggedPackage {
                batch_no: *bn,
                position: pos as u32,
                voter_id: pkg.voter_id,
                digest: d,
                cast_at: pkg.cast_at,
            });
            by_digest.insert(d, (pkg, wardens_crypto::Ciphertext::from_slice(ct).ok()?));
        }
    }
    let dk = KemDecapsKey::from_seed(&e.seed);
    let mut counted = counted_set(&e.params, &log, excluded).ok()?;
    if drop_first && !counted.is_empty() {
        counted.remove(0);
    }
    let mut sum = OpeningSum::new(usize::from(e.params.num_fields));
    for p in &counted {
        let (pkg, ct) = by_digest.get(&p.digest)?;
        let opening = check_share(&e.params, &e.matrix, e.index, &dk, pkg, ct).ok()?;
        sum.add(&opening).ok()?;
    }
    Some((counted_set_digest(&e.params.election_id, &counted), sum))
}
