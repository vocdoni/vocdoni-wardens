//! A scripted warden: a tokio-tungstenite client speaking the wire protocol with a real
//! `WardenSigningKey`. It answers the ceremony, stores offered packages, acks (or not),
//! reports, and publishes a real partial (or a tampered one, an abstain, or nothing).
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
use wardens_crypto::{Fp, KemDecapsKey, KemSeed, WardenSigningKey, os_rng};
use wardens_protocol::batch::{CustodyAck, CustodyNack};
use wardens_protocol::ceremony::{FlagKeyAck, WardenElectionKey, open_flag_key};
use wardens_protocol::package::{open_share, parse_package, pkg_digest};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::session::answer_challenge;
use wardens_protocol::tally::{
    Abstain, ExclusionReport, LoggedPackage, PartialResult, accumulate, select_counted,
};
use wardens_protocol::wire::{Frame, HubToWarden, WardenToHub, decode, encode};
use wardens_protocol::{Digest, ElectionId, WardenId};

pub const INITIATED: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tally {
    Partial,
    /// A validly signed partial with `sums[0] + 1`.
    Tampered,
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
    pub report: bool,
    pub report_bad: Vec<Digest>,
    pub tally: Tally,
    /// NACKs an offer holding any of these packages (listing those present) instead of acking.
    pub nack: Vec<Digest>,
    /// Lists only the first of them in each NACK.
    pub nack_one_at_a_time: bool,
    /// NACKs every offer, listing a package that is not in it.
    pub nack_bogus: bool,
    /// Answers nothing to an offer holding any of these packages.
    pub silent_for: Vec<Digest>,
    pub ack_tamper: AckTamper,
    /// Answers the flag-key push (verified elections) with a signed ack.
    pub flag_key: bool,
    /// Answers the zero-deal push (verified elections) with its signed zero package.
    pub zero: bool,
}

impl Default for Behavior {
    fn default() -> Self {
        Behavior {
            ceremony: true,
            ack: true,
            ack_delay: Duration::ZERO,
            report: true,
            report_bad: Vec::new(),
            tally: Tally::Partial,
            nack: Vec::new(),
            nack_one_at_a_time: false,
            nack_bogus: false,
            silent_for: Vec::new(),
            ack_tamper: AckTamper::None,
            flag_key: true,
            zero: true,
        }
    }
}

struct Elec {
    params: ElectionParams,
    index: u8,
    seed: KemSeed,
    key: WardenElectionKey,
    pending: BTreeMap<u32, (Digest, Vec<Vec<u8>>)>,
    committed: BTreeMap<u32, Vec<Vec<u8>>>,
}

struct Shared {
    sk: WardenSigningKey,
    id: WardenId,
    behavior: Mutex<Behavior>,
    elections: Mutex<HashMap<ElectionId, Elec>>,
}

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
                msg: HubToWarden::SessionAccepted { warden_id },
            }) => assert_eq!(warden_id, self.id),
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
            while let Some((id, msg)) = job_rx.recv().await {
                if let HubToWarden::CustodyOffer { .. } = &msg {
                    let delay = shared.behavior.lock().unwrap().ack_delay;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                }
                let s = shared.clone();
                let reply = tokio::task::spawn_blocking(move || handle(&s, msg))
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

/// Storage side effects of a push, applied in arrival order by the reader (so a slow signature
/// never delays them): offered packages become pending, `BatchCommitted` commits them.
fn observe(s: &Shared, msg: &HubToWarden) {
    let mut els = s.elections.lock().unwrap();
    match msg {
        HubToWarden::CustodyOffer {
            election_id,
            batch_no,
            d_b,
            packages,
            ..
        } => {
            if let Some(e) = els.get_mut(election_id) {
                e.pending.insert(*batch_no, (*d_b, packages.clone()));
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

/// The scripted reaction to one push (runs on the blocking pool: it signs).
fn handle(s: &Shared, msg: HubToWarden) -> Option<WardenToHub> {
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
            els.insert(
                params.election_id,
                Elec {
                    params,
                    index,
                    seed,
                    key: key.clone(),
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
            packages,
            ..
        } => {
            let (index, k) = {
                let els = s.elections.lock().unwrap();
                (els.get(&election_id)?.index, packages.len() as u32)
            };
            let mut bad: Vec<Digest> = packages
                .iter()
                .map(|p| pkg_digest(p))
                .filter(|d| b.nack.contains(d))
                .collect();
            if b.nack_one_at_a_time {
                bad.truncate(1);
            }
            if b.nack_bogus {
                bad = vec![[0xEE; 32]];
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
            if !b.ack
                || packages
                    .iter()
                    .any(|p| b.silent_for.contains(&pkg_digest(p)))
            {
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
        HubToWarden::FlagKey {
            election_id,
            index,
            ct,
            tag,
        } => {
            let els = s.elections.lock().unwrap();
            let e = els.get(&election_id)?;
            if !b.flag_key || index != e.index {
                return None;
            }
            open_flag_key(&e.params, index, &e.seed, &ct, &tag)?;
            Some(WardenToHub::FlagKeyAck(
                FlagKeyAck::create(&e.params, index, tag, &s.sk, &mut rng).unwrap(),
            ))
        }
        HubToWarden::ZeroDeal { key_set } => {
            use wardens_protocol::zero::{ZeroPackage, ZeroProver};
            let els = s.elections.lock().unwrap();
            let e = els.get(&key_set.params.election_id)?;
            if !b.zero {
                return None;
            }
            let vks = key_set.verify(&super::trusted(8), None).ok()?;
            let (pkg, proof) = wardens_protocol::testing::WitnessZeroProver
                .deal(&e.params, e.index, &vks.eks)
                .ok()?;
            Some(WardenToHub::ZeroPackage(
                ZeroPackage::create(&e.params, e.index, pkg, proof, &s.sk, &mut rng).unwrap(),
            ))
        }
        HubToWarden::TallyStart { manifest } => {
            if !b.report {
                return None;
            }
            let index = s
                .elections
                .lock()
                .unwrap()
                .get(&manifest.election_id)?
                .index;
            let r = ExclusionReport::create(
                manifest.election_id,
                index,
                manifest.manifest_head,
                b.report_bad.clone(),
                &s.sk,
                &mut rng,
            )
            .unwrap();
            Some(WardenToHub::ExclusionReport(r))
        }
        HubToWarden::ExclusionSet { set } => {
            let els = s.elections.lock().unwrap();
            let e = els.get(&set.election_id)?;
            match b.tally {
                Tally::Silent => None,
                Tally::Abstain => Some(WardenToHub::Abstain(
                    Abstain::create(
                        set.election_id,
                        e.index,
                        set.manifest_head,
                        set.exclusion_digest,
                        &s.sk,
                        &mut rng,
                    )
                    .unwrap(),
                )),
                Tally::Partial | Tally::Tampered => {
                    let mut sums = partial_sums(e, &set.as_set())?;
                    if b.tally == Tally::Tampered {
                        sums[0] += Fp::ONE;
                    }
                    Some(WardenToHub::PartialResult(
                        PartialResult::create(
                            set.election_id,
                            e.index,
                            set.manifest_head,
                            set.exclusion_digest,
                            &sums,
                            &s.sk,
                            &mut rng,
                        )
                        .unwrap(),
                    ))
                }
            }
        }
        HubToWarden::Finished { .. } | HubToWarden::ElectionFailed { .. } => Some(WardenToHub::Ok),
        _ => None,
    }
}

/// Real partial sums over `C = select_counted(log, X)` of the committed batches.
fn partial_sums(e: &Elec, excluded: &std::collections::BTreeSet<Digest>) -> Option<Vec<Fp>> {
    let mut log = Vec::new();
    let mut by_digest = HashMap::new();
    for (bn, pkgs) in &e.committed {
        for (pos, bytes) in pkgs.iter().enumerate() {
            let pkg = parse_package(&e.params, bytes).ok()?;
            let d = pkg_digest(bytes);
            log.push(LoggedPackage {
                batch_no: *bn,
                position: pos as u32,
                voter_id: pkg.handle,
                digest: d,
            });
            by_digest.insert(d, pkg);
        }
    }
    let dk = KemDecapsKey::from_seed(&e.seed);
    let mut sums = vec![Fp::ZERO; usize::from(e.params.num_fields)];
    for p in select_counted(&log, excluded) {
        let pkg = by_digest.get(&p.digest)?;
        let shares = open_share(&e.params, e.index, &dk, pkg).ok()?;
        accumulate(&mut sums, &shares);
    }
    Some(sums)
}
