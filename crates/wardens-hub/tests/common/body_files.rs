//! Helpers of `tests/body_files.rs` and the purge tests of `tests/retention.rs`: a store with
//! envelopes of known bodies, the files a hub's data directory holds, and a finished election
//! with a re-vote and an exclusion.
#![allow(dead_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{Connection, params};
use wardens_crypto::{Ciphertext, Digest};
use wardens_hub::bodies::{BodyRead, BodyStore, FileBodies};
use wardens_hub::store as hub_store;
use wardens_hub::store::{EnqueueJob, QueueIn, QueueLimits};
use wardens_protocol::complaint::{
    ComplaintClaim, ComplaintError, ComplaintVerifier, complaint_digest, encode_complaint,
};
use wardens_protocol::package::{BallotEnvelope, CAST_AT_RANGE, ENVELOPE_VERSION, HEADER_LEN};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{CloseResponse, routes};

use super::*;

pub const NOW: i64 = 1_000_000;

pub const ROOMY: QueueLimits = QueueLimits {
    rows: 1_000_000,
    bytes: 1 << 40,
    total_bytes: 1 << 40,
    per_voter: 4,
    voter_burst: 0,
    voter_refill_ms: 0,
};

/// A store with each election of `eids` in `ready` under a key of its own (params not decoded by the store paths used here).
pub fn store_with(name: &str, eids: &[[u8; 32]]) -> (std::path::PathBuf, Connection) {
    let path = tmpdir(name).join("hub.db");
    let conn = hub_store::open(&path).unwrap();
    for eid in eids {
        conn.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis)
             VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
            params![eid.as_slice(), [1u8; 32].as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO cts_keys (election_id, key) VALUES (?1, ?2)",
            params![eid.as_slice(), key_of(eid).as_slice()],
        )
        .unwrap();
    }
    (path, conn)
}

/// The ciphertext key [`store_with`] gives election `eid`.
pub fn key_of(eid: &[u8; 32]) -> [u8; 32] {
    wardens_crypto::h("ballot-ctx", &[eid, b"test key"])
}

/// Package `d` of voter `v` (its real `pkg-digest`), with a proof and two ciphertexts.
pub fn row(d: u8, v: u8) -> QueueIn {
    let mut package = vec![d; HEADER_LEN + 100];
    package[CAST_AT_RANGE].copy_from_slice(&10u64.to_le_bytes());
    QueueIn {
        digest: wardens_protocol::package::pkg_digest(&package),
        voter_id: [v; 32],
        nonce: [d; 32],
        cast_at: 10,
        envelope: BallotEnvelope {
            version: ENVELOPE_VERSION,
            package,
            voter_pk: vec![v; 4],
            voter_sig: vec![v; 8],
            validity_proof: Some(vec![d ^ 0x55; 64]),
            csp_sig: None,
        },
        cts: vec![vec![d; 1088], vec![d.wrapping_add(1); 1088]],
    }
}

pub fn job(eid: [u8; 32], rows: Vec<QueueIn>) -> EnqueueJob {
    EnqueueJob {
        eid,
        start: 0,
        end: u64::MAX,
        voter_cap: 1_000_000,
        max_rejected: None,
        close_cap: None,
        rows,
    }
}

/// Batch 0 of one queued row, offered, as the worker holds it.
pub fn inflight(r: &QueueIn) -> wardens_hub::custody::InFlight {
    wardens_hub::custody::InFlight {
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        batch: Arc::new(wardens_hub::admission::AdmittedBatch {
            cast_ats: vec![
                wardens_protocol::package::header_cast_at(&r.envelope.package).unwrap_or(0),
            ],
            digests: vec![r.digest],
            body_hashes: vec![address(&r.envelope)],
            voter_ids: vec![r.voter_id],
            nonces: vec![r.nonce],
            cts: vec![r.cts.clone()],
            sums: None,
        }),
        acks: Default::default(),
        nacked: Default::default(),
        spent: Default::default(),
        readmission: false,
        parked: Default::default(),
        deadline: tokio::time::Instant::now(),
        offered_at: tokio::time::Instant::now(),
        first_ack_at: None,
        quorum_at: None,
        offer: None,
    }
}

/// The address of an envelope's body as the hub stores it (the envelope in its stored form).
pub fn address(env: &BallotEnvelope) -> Digest {
    wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(env).unwrap())
}

/// The body files of the hub in `dir`.
pub fn dir_files(dir: &Path) -> FileBodies {
    FileBodies::open(&dir.join("hub.db"))
}

/// Problems the full file check finds in the hub file at `path`: none on a sound store.
pub fn file_problems(path: &Path) -> Vec<String> {
    let c = hub_store::open_reader(path).unwrap();
    hub_store::check_files(&c, &FileBodies::open(path), None, false, &|| false).unwrap()
}

/// What the body directory holds at an address: its body file, its envelope file.
pub fn on_disk(files: &FileBodies, eid: &[u8; 32], hash: &Digest) -> (bool, bool) {
    (
        files.address(eid, hash).exists(),
        files.env_path(eid, hash).exists(),
    )
}

/// Reads a body through the store, as the hub's readers do.
pub fn read(files: &FileBodies, eid: &[u8; 32], hash: &Digest) -> BodyRead {
    BodyStore::read(files, eid, hash).unwrap()
}

/// Accepts every complaint proof.
pub struct AnyComplaint;

impl ComplaintVerifier for AnyComplaint {
    fn verify(
        &self,
        _: &ElectionParams,
        _: u8,
        _: &[u8],
        _: &Ciphertext,
        _: &Digest,
        _: &ComplaintClaim,
        _: &[u8],
    ) -> Result<(), ComplaintError> {
        Ok(())
    }
}

/// A finished verified election: voter 0 votes twice (the first superseded), voter 1 once,
/// voter 2 once and is excluded by warden 1's complaint. Returns the cluster, the org and the
/// four logged envelopes in that order.
pub async fn finished_with_exclusion(name: &str, seed: u64) -> (Cluster, Org, Vec<BallotEnvelope>) {
    let c = Cluster::start(name, 3, |cfg| {
        cfg.complaint_verifier = Arc::new(AnyComplaint);
    })
    .await;
    let mut org = Org::new(seed, &ElectionSpec::new(3, 2, 2, 2, 3));
    let vks = c.ready(&mut org).await;
    let start = vks.params.start;
    let b0 = vec![
        org.ballot_at(&vks, 0, &[1, 2], start),
        org.ballot(&vks, 1, &[0, 1]),
    ];
    let b1 = vec![
        org.ballot_at(&vks, 0, &[2, 0], start + 1),
        org.ballot(&vks, 2, &[1, 1]),
    ];
    c.http
        .submit_logged(&org.params, &org.batch(b0.clone()))
        .await;
    c.http
        .submit_logged(&org.params, &org.batch(b1.clone()))
        .await;
    let bad = org.digest(&b1[1]);
    let blob = encode_complaint(&ComplaintClaim::Malformed, &org.ct(&b1[1], 1), &[7]);
    let entry = wardens_protocol::complaint::ReadyEntry {
        digest: bad,
        proof_digest: complaint_digest(&blob),
    };
    c.wardens[0].set_behavior(|b| b.ready_entries = vec![entry]);
    let _: CloseResponse = c
        .http
        .post_ok(&routes::close(&org.eid()), &org.close())
        .await;
    let up = upload(org.eid(), 1, bad, blob);
    assert_eq!(
        c.wardens[0].send_initiated(up).await,
        Some(wardens_protocol::wire::HubToWarden::Ok)
    );
    c.http
        .wait_state(&org.eid(), sc(Duration::from_secs(60)), |s| {
            s == ElectionState::Finished
        })
        .await;
    let logged = [b0, b1].concat().iter().map(|e| org.public(e)).collect();
    (c, org, logged)
}

/// Waits until the hub in `dir` has purged every terminal election.
pub async fn wait_purged(dir: &Path) {
    let db = dir.join("hub.db");
    let done = wait_for(sc(Duration::from_secs(30)), || {
        let db = db.clone();
        async move {
            let c = Connection::open(db).unwrap();
            let left: i64 = c
                .query_row(
                    "SELECT count(*) FROM elections WHERE purged_at IS NULL",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            (left == 0).then_some(())
        }
    })
    .await;
    assert!(done.is_some(), "not purged");
}

/// Posts `batch` and ignores the answer: a hub that crashes on it may close the connection.
pub fn post_and_forget(
    http_base: std::net::SocketAddr,
    batch: &wardens_protocol::wire::SubmitBatch,
) {
    let body = wardens_protocol::wire::encode(batch).unwrap();
    let url = format!("http://{http_base}{}", routes::batches(&batch.election_id));
    tokio::spawn(async move {
        let _ = reqwest::Client::new()
            .post(url)
            .header("content-type", "application/octet-stream")
            .header(
                wardens_protocol::wire::PROTOCOL_HEADER,
                wardens_protocol::wire::PROTOCOL_VERSION.to_string(),
            )
            .body(body)
            .send()
            .await;
    });
}
