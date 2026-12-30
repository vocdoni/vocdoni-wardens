//! AC17 with real proofs: a hub of the previous release (schema 22, protocol 12;
//! `wardens-hub/tests/fixtures/hub-v22-proofs.*`, recorded by that release: ν = 3, two counted
//! ballots and one excluded by a proven complaint, P16x4 ballot proofs) migrates at start, and
//! the CLI's verifier, with the ballot proofs and the complaint checked, passes on it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use wardens_ballot::validator::PolicyValidator;
use wardens_circuit::validator::StarkValidator;
use wardens_complaint::wardens::{AuditingComplaintVerifier, WardensComplaintVerifier};
use wardens_crypto::Ciphertext;
use wardens_protocol::Digest;
use wardens_protocol::complaint::{ComplaintClaim, ComplaintError, ComplaintVerifier};
use wardens_protocol::params::{ElectionParams, TrustedWardens};
use wardens_sdk_wasm::report::{BODIES_NOT_BOUND, CheckKind, Report, Verdict};

struct Fixture {
    election: String,
    trusted: String,
    tally: Vec<String>,
}

fn fixture() -> Fixture {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../wardens-hub/tests/fixtures");
    let side = std::fs::read_to_string(dir.join("hub-v22-proofs.json")).expect("sidecar");
    let side: serde_json::Value = serde_json::from_str(&side).expect("sidecar json");
    let strings = |k: &str| -> Vec<String> {
        (side[k].as_array().expect(k).iter())
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_string))
            .collect()
    };
    Fixture {
        election: side["election_id"].as_str().expect("id").to_string(),
        trusted: strings("trusted_wardens").join("\n") + "\n",
        tally: strings("tally"),
    }
}

/// A fresh copy of the fixture's `hub.db`, edited by `edit` while still at schema 22.
fn copy(name: &str, edit: impl FnOnce(&rusqlite::Connection)) -> PathBuf {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../wardens-hub/tests/fixtures/hub-v22-proofs.db");
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::copy(src, dir.join("hub.db")).expect("copy");
    edit(&rusqlite::Connection::open(dir.join("hub.db")).expect("open"));
    dir
}

/// This hub on `dir` (the migration to 23 runs first) with the registry the fixture's hub kept,
/// and the trusted wardens of that registry.
async fn start(dir: PathBuf) -> (wardens_hub::HubHandle, TrustedWardens) {
    let registry = {
        let db = rusqlite::Connection::open(dir.join("hub.db")).expect("open");
        let mut stmt = (db.prepare("SELECT slh_pk, display_name FROM wardens ORDER BY rowid"))
            .expect("wardens");
        stmt.query_map([], |r| {
            Ok(wardens_hub::RegisteredWarden {
                slh_pk: wardens_crypto::WardenPublicKey::from_bytes(&r.get::<_, Vec<u8>>(0)?)
                    .expect("key"),
                display_name: r.get(1)?,
            })
        })
        .expect("query")
        .collect::<Result<Vec<_>, _>>()
        .expect("rows")
    };
    let trusted =
        TrustedWardens::from_public_keys(registry.iter().map(|w| w.slh_pk)).expect("trusted");
    let config = wardens_hub::HubConfig::with_defaults(
        "127.0.0.1:0".parse().expect("addr"),
        dir,
        registry,
        Arc::new(StarkValidator::new()),
        Arc::new(WardensComplaintVerifier),
    );
    let hub = wardens_hub::run(config)
        .await
        .expect("the hub migrates and starts");
    (hub, trusted)
}

/// The CLI's verifier, ballot proofs checked, on the migrated hub.
async fn audit(dir: PathBuf, f: &Fixture) -> Report {
    let (hub, _) = start(dir).await;
    let url = format!("http://{}", hub.addr);
    let report = wardens_sdk_wasm::verify_election(
        &url,
        &f.election,
        &f.trusted,
        "user",
        true,
        None,
        None,
        None,
    )
    .await;
    hub.shutdown().await;
    report
}

/// The SDK's audit of the migrated election, ballot proofs checked, with `complaints`.
async fn sdk_audit(
    dir: PathBuf,
    f: &Fixture,
    complaints: &dyn ComplaintVerifier,
) -> Result<wardens_sdk::VerifiedOutcome, wardens_sdk::SdkError> {
    let (hub, trusted) = start(dir).await;
    let url = format!("http://{}", hub.addr);
    let client = wardens_sdk::HubClient::new(&url, Duration::from_secs(60)).expect("client");
    let eid = wardens_protocol::wire::parse_hex32(&f.election).expect("id");
    let bytes = (client.policy(&eid).await.expect("policy")).expect("a stored policy");
    let policy = wardens_ballot::params::StarkElectionParams::decode(&bytes).expect("decode");
    // The fixture's complaint is a `0xC5` proof: only its election's legacy suite admits it.
    (complaints.bind_policy(&policy.wardens, &bytes)).expect("the policy binds");
    let auditor = StarkValidator::auditing();
    PolicyValidator::register(&auditor, &policy).expect("the legacy suite registers");
    let out =
        wardens_sdk::verify_verified_election(&client, &eid, &trusted, complaints, Some(&auditor))
            .await;
    hub.shutdown().await;
    out
}

/// The auditor's real complaint verifier, counting its calls; with `flip`, on the proof with one
/// byte changed after the warden's signature over it was checked.
#[derive(Default)]
struct RealComplaints {
    flip: bool,
    calls: AtomicUsize,
    inner: AuditingComplaintVerifier,
}

impl ComplaintVerifier for RealComplaints {
    fn bind_policy(&self, params: &ElectionParams, policy: &[u8]) -> Result<(), ComplaintError> {
        self.inner.bind_policy(params, policy)
    }

    fn verify(
        &self,
        params: &ElectionParams,
        index: u8,
        ek: &[u8],
        ct: &Ciphertext,
        ctx: &Digest,
        claim: &ComplaintClaim,
        proof: &[u8],
    ) -> Result<(), ComplaintError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut proof = proof.to_vec();
        if self.flip {
            let mid = proof.len() / 2;
            proof[mid] ^= 0x01;
        }
        self.inner.verify(params, index, ek, ct, ctx, claim, &proof)
    }
}

/// The migrated election's complaint goes through the real complaint verifier, which passes it,
/// and refuses it with one byte of its proof changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_real_complaint_verifier_checks_the_migrated_complaint() {
    let f = fixture();
    let real = RealComplaints::default();
    let out = sdk_audit(copy("legacy-audit-sdk", |_| {}), &f, &real)
        .await
        .expect("verified");
    assert_eq!(out.excluded, 1);
    assert!(
        real.calls.load(Ordering::SeqCst) >= 1,
        "the complaint was checked"
    );
    let flipped = RealComplaints {
        flip: true,
        ..RealComplaints::default()
    };
    let out = sdk_audit(copy("legacy-audit-sdk-flip", |_| {}), &f, &flipped).await;
    assert!(out.is_err(), "{out:?}");
    assert!(flipped.calls.load(Ordering::SeqCst) >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_protocol_12_election_with_real_proofs_verifies_after_the_migration() {
    let f = fixture();
    let r = audit(copy("legacy-audit-ok", |_| {}), &f).await;
    assert_eq!(r.verdict, Verdict::Verified, "{r:?}");
    assert_eq!(r.check_kind, CheckKind::FullWithProofs);
    assert!(r.ballot_proofs_checked, "{r:?}");
    assert_eq!(r.bodies_bound_by_freeze, Some(false));
    assert!(r.warnings.iter().any(|w| w == BODIES_NOT_BOUND), "{r:?}");
    assert_eq!((r.excluded_count, r.counted_count), (Some(1), Some(2)));
    assert_eq!(r.tally, Some(f.tally.clone()));
}

/// Runs `update` with the write-once trigger `name` lifted, then puts it back as it was.
fn past_trigger(c: &rusqlite::Connection, name: &str, update: impl FnOnce(&rusqlite::Connection)) {
    let sql: String = c
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?1",
            [name],
            |r| r.get(0),
        )
        .expect("trigger");
    c.execute_batch(&format!("DROP TRIGGER {name}"))
        .expect("drop");
    update(c);
    c.execute_batch(&sql).expect("restore");
}

/// A counted ballot's proof with one byte changed before the migration: the body still opens
/// at its (new) address, and the real verifier refuses the proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_ballot_proof_of_the_migrated_election_is_refuted() {
    let f = fixture();
    let dir = copy("legacy-audit-proof", |c| {
        // Body 1 is the first counted ballot; its proof follows its envelope.
        let (env_len, len): (i64, i64) = c
            .query_row(
                "SELECT env_len, len FROM ballot_bodies WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("body 1");
        let mut at = (env_len + len) / 2;
        let parts: Vec<(i64, Vec<u8>)> = c
            .prepare("SELECT id, bytes FROM ballot_body_parts WHERE id / 4096 = 1 ORDER BY id")
            .expect("parts")
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .expect("parts")
            .collect::<Result<_, _>>()
            .expect("parts");
        let (id, mut bytes) = (parts.into_iter())
            .find(|(_, b)| {
                let inside = at < b.len() as i64;
                if !inside {
                    at -= b.len() as i64;
                }
                inside
            })
            .expect("the part holding the offset");
        bytes[at as usize] ^= 0x01;
        past_trigger(c, "ballot_body_parts_written_once", |c| {
            c.execute(
                "UPDATE ballot_body_parts SET bytes = ?2 WHERE id = ?1",
                rusqlite::params![id, bytes],
            )
            .expect("edit");
        });
    });
    let r = audit(dir, &f).await;
    assert_eq!(r.verdict, Verdict::Refuted, "{r:?}");
    assert!(!r.ballot_proofs_checked);
    let error = r.error.unwrap_or_default();
    assert!(error.contains("proof"), "{error}");
    eprintln!("PROOF: {error}");
}

/// The complaint proof with one byte changed in the hub: not the proof its warden signed, so the
/// evidence is missing (incomplete), as for an unserved complaint; never accepted as verified.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_complaint_proof_of_the_migrated_election_is_incomplete() {
    let f = fixture();
    let dir = copy("legacy-audit-complaint", |c| {
        let mut proof: Vec<u8> = c
            .query_row("SELECT proof FROM complaints", [], |r| r.get(0))
            .expect("complaint");
        let mid = proof.len() / 2;
        proof[mid] ^= 0x01;
        past_trigger(c, "complaints_immutable", |c| {
            c.execute("UPDATE complaints SET proof = ?1", [proof])
                .expect("edit");
        });
    });
    let r = audit(dir, &f).await;
    assert_eq!(r.verdict, Verdict::Incomplete, "{r:?}");
    let error = r.error.unwrap_or_default();
    assert!(error.contains("complaint"), "{error}");
    eprintln!("COMPLAINT: {error}");
}
