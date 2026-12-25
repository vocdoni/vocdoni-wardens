//! Hub sqlite store (D9, D7.8 hub rules): immutable manifest and exclusion set, log uniqueness.
mod common;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use rusqlite::params;
use wardens_crypto::{CT_LEN, Ciphertext, Fp};
use wardens_hub::admission::AdmittedBatch;
use wardens_hub::custody::InFlight;
use wardens_hub::store as hub_store;
use wardens_hub::store::{HubStoreError, Put};
use wardens_protocol::batch::CustodyCertificate;
use wardens_protocol::package::{
    BallotEnvelope, Package, kem_ct_digest, parse_package, pkg_digest,
};
use wardens_protocol::params::ElectionParams;
use wardens_protocol::state::ElectionState;
use wardens_protocol::tally::{CommitmentSums, ExclusionSet, counted_set};
use wardens_protocol::wire::AdmissionError;

/// The body store of `conn`'s file, as the hub opens it.
fn bs(conn: &rusqlite::Connection) -> wardens_hub::bodies::FileBodies {
    wardens_hub::bodies::FileBodies::of(conn)
}

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-hub-store")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn hub_manifest_is_stored_once() {
    let dir = tmpdir("hub");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [3u8; 32];
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis) VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
        params![eid.as_slice(), [4u8; 32].as_slice()],
    ).unwrap();
    let m = hub_store::close_and_store_manifest(&mut conn, &eid, 10).unwrap();
    assert_eq!((m.batch_count, m.manifest_head), (0, [4u8; 32]));
    assert_eq!(
        hub_store::close_and_store_manifest(&mut conn, &eid, 11).unwrap(),
        m
    );
    assert!(
        conn.execute("UPDATE manifests SET bytes = x'00'", [])
            .is_err()
    );
    drop(conn);
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    assert_eq!(
        hub_store::close_and_store_manifest(&mut conn, &eid, 12).unwrap(),
        m
    );
}

fn ready_election(conn: &rusqlite::Connection, eid: [u8; 32], genesis: [u8; 32]) {
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis) VALUES (?1, x'00', x'00', 'ready', 0, ?2)",
        params![eid.as_slice(), genesis.as_slice()],
    )
    .unwrap();
    // As an election of schema 23: its ciphertexts are stored as they are.
    conn.execute(
        "INSERT INTO cts_keys (election_id, key) VALUES (?1, NULL)",
        [eid.as_slice()],
    )
    .unwrap();
}

#[test]
fn manifest_insert_is_rejected_by_trigger_on_update() {
    let dir = tmpdir("triggers");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [8u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let m = hub_store::close_and_store_manifest(&mut conn, &eid, 1).unwrap();
    // A second row, an update and a delete are all refused; the stored bytes stay.
    assert!(
        conn.execute(
            "INSERT INTO manifests (election_id, bytes) VALUES (?1, x'00')",
            params![eid.as_slice()]
        )
        .is_err()
    );
    assert!(
        conn.execute("UPDATE manifests SET bytes = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM manifests", []).is_err());
    assert_eq!(hub_store::stored_manifest(&conn, &eid).unwrap(), Some(m));
    let set = ExclusionSet::from_digests(eid, [4; 32], [[5; 32]]);
    conn.execute(
        "INSERT INTO exclusion_sets (election_id, bytes) VALUES (?1, ?2)",
        params![
            eid.as_slice(),
            wardens_protocol::wire::encode(&set).unwrap()
        ],
    )
    .unwrap();
    assert!(
        conn.execute("UPDATE exclusion_sets SET bytes = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM exclusion_sets", []).is_err());
    assert_eq!(
        hub_store::stored_exclusion_set(&conn, &eid).unwrap(),
        Some(set)
    );
    // A close in a later state returns the stored manifest unchanged, never a new one.
    assert_eq!(
        hub_store::close_and_store_manifest(&mut conn, &eid, 3)
            .unwrap()
            .manifest_head,
        [4; 32]
    );
}

/// A stand-in envelope: the package is the digest, key and signature derive from the voter.
fn envelope(d: &[u8; 32], v: &[u8; 32], proof: Option<Vec<u8>>) -> BallotEnvelope {
    BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package: d.to_vec(),
        voter_pk: [v.as_slice(), b"pk"].concat(),
        voter_sig: [v.as_slice(), b"sig"].concat(),
        validity_proof: proof,
        csp_sig: None,
    }
}

thread_local! {
    /// The envelope of each digest a test's batch carries: a batch in custody keeps none, so
    /// [`stage`] writes its bodies from here.
    static ENVELOPES: std::cell::RefCell<std::collections::HashMap<[u8; 32], BallotEnvelope>> =
        Default::default();
}

fn envelope_of(d: &[u8; 32]) -> BallotEnvelope {
    ENVELOPES.with(|m| m.borrow().get(d).cloned().unwrap())
}

/// Package `pos` of `inf` becomes `env`: its `cast_at` in the batch, its body when staged.
fn set_envelope(inf: &mut InFlight, pos: usize, env: BallotEnvelope) {
    let batch = Arc::get_mut(&mut inf.batch).unwrap();
    batch.cast_ats[pos] = wardens_protocol::package::header_cast_at(&env.package).unwrap_or(0);
    let d = batch.digests[pos];
    ENVELOPES.with(|m| m.borrow_mut().insert(d, env));
}

fn inflight(
    batch_no: u32,
    prev_head: [u8; 32],
    rows: &[([u8; 32], [u8; 32], [u8; 32])],
) -> InFlight {
    for (d, v, _) in rows {
        ENVELOPES.with(|m| m.borrow_mut().insert(*d, envelope(d, v, None)));
    }
    InFlight {
        batch_no,
        prev_head,
        d_b: [batch_no as u8 + 100; 32],
        k: rows.len() as u32,
        batch: Arc::new(AdmittedBatch {
            cast_ats: (rows.iter())
                .map(|(d, v, _)| {
                    wardens_protocol::package::header_cast_at(&envelope(d, v, None).package)
                        .unwrap_or(0)
                })
                .collect(),
            digests: rows.iter().map(|(d, _, _)| *d).collect(),
            body_hashes: rows.iter().map(|(d, _, _)| *d).collect(),
            voter_ids: rows.iter().map(|(_, v, _)| *v).collect(),
            nonces: rows.iter().map(|(_, _, n)| *n).collect(),
            cts: rows.iter().map(|_| Vec::new()).collect(),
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

/// Leaves each package of `inf` as an enqueue would (a body and a queue row), unless it is
/// queued or held already or the election takes no ballot: a commit logs them from there.
/// Returns the digests it queued.
fn stage(conn: &rusqlite::Connection, eid: [u8; 32], inf: &InFlight) -> Vec<[u8; 32]> {
    let open: bool = conn
        .query_row(
            "SELECT state = 'ready' AND close_requested_at IS NULL FROM elections
             WHERE election_id = ?1",
            [eid.as_slice()],
            |r| r.get(0),
        )
        .unwrap();
    let b = &inf.batch;
    let mut staged = Vec::new();
    for ((d, v), n) in b.digests.iter().zip(&b.voter_ids).zip(&b.nonces) {
        let env = &envelope_of(d);
        let known: bool = conn
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2)
                     OR EXISTS (SELECT 1 FROM quarantine WHERE election_id = ?1
                         AND pkg_digest = ?2 AND state = 'held')",
                params![eid.as_slice(), d.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        if known || !open {
            continue;
        }
        let body = hub_store::insert_body(conn, &eid, env).unwrap();
        let cast_at = wardens_protocol::package::header_cast_at(&env.package).unwrap_or(0) as i64;
        conn.execute(
            "INSERT INTO ingest_queue (election_id, seq, pkg_digest, voter_id, nonce, cast_at,
                 received_at, bytes, state, body_id, head, pkg_len)
             SELECT ?1, next_seq, ?2, ?3, ?4, ?5, 0, ?6, 'queued', ?7, ?8, ?9
             FROM elections WHERE election_id = ?1",
            params![
                eid.as_slice(),
                d.as_slice(),
                v.as_slice(),
                n.as_slice(),
                cast_at,
                wardens_protocol::wire::envelope_bytes(env) as i64,
                body,
                hub_store::head_of(&env.package, 0),
                env.package.len() as i64
            ],
        )
        .unwrap();
        staged.push(*d);
    }
    staged
}

/// `inf` with each package's ciphertexts as the store holds them, as a batch loaded from the
/// queue or the quarantine carries them.
fn with_stored_cts(conn: &rusqlite::Connection, eid: [u8; 32], inf: &InFlight) -> InFlight {
    let mut batch = (*inf.batch).clone();
    batch.cts = (batch.digests.iter())
        .map(|d| {
            conn.prepare(
                "SELECT ct FROM cts WHERE election_id = ?1 AND pkg_digest = ?2 ORDER BY idx",
            )
            .unwrap()
            .query_map(params![eid.as_slice(), d.as_slice()], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
        })
        .collect();
    InFlight {
        batch: Arc::new(batch),
        ..inflight(inf.batch_no, inf.prev_head, &[])
    }
}

/// [`hub_store::commit_batch`] of a batch [`stage`]d first, as the worker commits one: its
/// ciphertexts as stored. A refused commit leaves the queue as it found it.
#[allow(clippy::too_many_arguments)]
fn commit_batch(
    conn: &mut rusqlite::Connection,
    eid: &[u8; 32],
    inf: &InFlight,
    cert: &CustodyCertificate,
    head: &[u8; 32],
    now: i64,
    cap: u32,
    sums: &[u8],
) -> Result<Vec<[u8; 32]>, HubStoreError> {
    let staged = stage(conn, *eid, inf);
    let inf = InFlight {
        d_b: inf.d_b,
        k: inf.k,
        ..with_stored_cts(conn, *eid, inf)
    };
    let r = hub_store::commit_batch(conn, eid, &inf, cert, head, now, cap, sums);
    if r.is_err() {
        for d in staged {
            conn.execute(
                "DELETE FROM ingest_queue WHERE election_id = ?1 AND pkg_digest = ?2",
                params![eid.as_slice(), d.as_slice()],
            )
            .unwrap();
        }
    }
    r
}

fn cert(inf: &InFlight, eid: [u8; 32]) -> CustodyCertificate {
    CustodyCertificate {
        election_id: eid,
        batch_no: inf.batch_no,
        prev_head: inf.prev_head,
        d_b: inf.d_b,
        k: inf.k,
        acks: vec![],
    }
}

#[test]
fn commit_batch_enforces_unique_digest_and_nonce() {
    let dir = tmpdir("unique");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    let genesis = [1u8; 32];
    ready_election(&conn, eid, genesis);
    assert_eq!(
        hub_store::log_len_and_head(&conn, &eid).unwrap(),
        (0, genesis)
    );

    let b0 = inflight(
        0,
        genesis,
        &[
            ([10; 32], [20; 32], [30; 32]),
            ([11; 32], [21; 32], [31; 32]),
        ],
    );
    commit_batch(
        &mut conn,
        &eid,
        &b0,
        &cert(&b0, eid),
        &[50; 32],
        1,
        u32::MAX,
        &[],
    )
    .unwrap();
    assert_eq!(
        hub_store::log_len_and_head(&conn, &eid).unwrap(),
        (1, [50; 32])
    );

    // Same pkgDigest again, and the same (voter_id, nonce) under a new digest: both refused by
    // the UNIQUE constraints, nothing of the batch is inserted.
    let dup_digest = inflight(
        1,
        [50; 32],
        &[
            ([12; 32], [22; 32], [32; 32]),
            ([10; 32], [23; 32], [33; 32]),
        ],
    );
    assert!(
        commit_batch(
            &mut conn,
            &eid,
            &dup_digest,
            &cert(&dup_digest, eid),
            &[51; 32],
            2,
            u32::MAX,
            &[]
        )
        .is_err()
    );
    let dup_nonce = inflight(1, [50; 32], &[([13; 32], [20; 32], [30; 32])]);
    assert!(
        commit_batch(
            &mut conn,
            &eid,
            &dup_nonce,
            &cert(&dup_nonce, eid),
            &[51; 32],
            2,
            u32::MAX,
            &[]
        )
        .is_err()
    );
    assert_eq!(
        hub_store::log_len_and_head(&conn, &eid).unwrap(),
        (1, [50; 32])
    );
    let n_pkgs: u32 = conn
        .query_row("SELECT COUNT(*) FROM log_packages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_pkgs, 2);

    // The admission pre-check names DuplicatePackage before ReusedNonce.
    let found = hub_store::digest_or_nonce_in_log(
        &conn,
        &eid,
        &[[10; 32], [13; 32], [14; 32], [11; 32]],
        &[
            ([20; 32], [30; 32]),
            ([20; 32], [30; 32]),
            ([24; 32], [34; 32]),
            ([99; 32], [99; 32]),
        ],
    )
    .unwrap();
    assert_eq!(
        found,
        vec![
            (0, AdmissionError::DuplicatePackage),
            (1, AdmissionError::ReusedNonce),
            (3, AdmissionError::DuplicatePackage),
        ]
    );

    // A batch at the wrong position is refused.
    let skip = inflight(2, [50; 32], &[([15; 32], [25; 32], [35; 32])]);
    assert!(matches!(
        commit_batch(
            &mut conn,
            &eid,
            &skip,
            &cert(&skip, eid),
            &[52; 32],
            3,
            u32::MAX,
            &[]
        ),
        Err(HubStoreError::InvalidState(ElectionState::Ready))
    ));

    // After the manifest no entry can be appended (D7.0 / preflight F4).
    let m = hub_store::close_and_store_manifest(&mut conn, &eid, 4).unwrap();
    assert_eq!((m.batch_count, m.manifest_head), (1, [50; 32]));
    let late = inflight(1, [50; 32], &[([16; 32], [26; 32], [36; 32])]);
    assert!(matches!(
        commit_batch(
            &mut conn,
            &eid,
            &late,
            &cert(&late, eid),
            &[53; 32],
            5,
            u32::MAX,
            &[]
        ),
        Err(HubStoreError::InvalidState(ElectionState::Closing))
    ));
    assert_eq!(hub_store::log_entries(&conn, &eid).unwrap().len(), 1);
}

#[test]
fn the_cap_check_and_the_commit_bound_the_logged_voters() {
    let dir = tmpdir("voter_cap");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [7u8; 32];
    let genesis = [1u8; 32];
    ready_election(&conn, eid, genesis);
    let b0 = inflight(
        0,
        genesis,
        &[
            ([10; 32], [20; 32], [30; 32]),
            ([11; 32], [21; 32], [31; 32]),
        ],
    );
    commit_batch(&mut conn, &eid, &b0, &cert(&b0, eid), &[50; 32], 1, 3, &[]).unwrap();
    let refusals = |conn: &rusqlite::Connection, voters: &[[u8; 32]], cap| {
        hub_store::cap_refusals(conn, &eid, voters, cap).unwrap()
    };
    let over = vec![(1, AdmissionError::VoterCapReached)];
    // Two slots used: a batch that fits the cap even if all new passes, at the boundary too.
    assert_eq!(refusals(&conn, &[[22; 32]], 3), vec![]);
    assert_eq!(refusals(&conn, &[[22; 32], [23; 32]], 4), vec![]);
    // One over the boundary: a logged voter still passes, a second new one does not.
    assert_eq!(refusals(&conn, &[[20; 32], [22; 32]], 3), vec![]);
    assert_eq!(refusals(&conn, &[[22; 32], [22; 32]], 3), vec![]);
    assert_eq!(refusals(&conn, &[[22; 32], [23; 32]], 3), over);
    // The commit itself refuses a batch over the cap, naming the first voter over it, and
    // inserts nothing.
    let b1 = inflight(
        1,
        [50; 32],
        &[
            ([12; 32], [22; 32], [32; 32]),
            ([13; 32], [23; 32], [33; 32]),
        ],
    );
    assert!(matches!(
        commit_batch(&mut conn, &eid, &b1, &cert(&b1, eid), &[51; 32], 2, 3, &[]),
        Err(HubStoreError::VoterCap(d)) if d == [13; 32]
    ));
    assert_eq!(
        hub_store::log_len_and_head(&conn, &eid).unwrap(),
        (1, [50; 32])
    );
    let n_pkgs: u32 = conn
        .query_row("SELECT COUNT(*) FROM log_packages", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n_pkgs, 2);
    assert_eq!(hub_store::voter_slots(&conn, &eid).unwrap(), 2);
    commit_batch(&mut conn, &eid, &b1, &cert(&b1, eid), &[51; 32], 2, 4, &[]).unwrap();
    assert_eq!(hub_store::voter_slots(&conn, &eid).unwrap(), 4);
}

#[test]
fn hub_schema_is_versioned_and_any_other_version_is_refused() {
    let dir = tmpdir("schema_version");
    let version = |c: &rusqlite::Connection| {
        c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap()
    };
    let path = dir.join("hub.db");
    let conn = hub_store::open(&path).unwrap();
    assert_eq!(version(&conn), hub_store::HUB_SCHEMA_VERSION);
    ready_election(&conn, [1u8; 32], [0; 32]);
    drop(conn);
    // Reopening keeps the rows.
    let conn = hub_store::open(&path).unwrap();
    assert_eq!(
        hub_store::election_state(&conn, &[1u8; 32]).unwrap(),
        Some(ElectionState::Ready)
    );
    drop(conn);
    // 16 to 20, the versions migrated, are `tests/migration.rs`'s.
    for (name, v) in [("older", 15), ("newer", hub_store::HUB_SCHEMA_VERSION + 1)] {
        let p = dir.join(format!("{name}.db"));
        drop(hub_store::open(&p).unwrap());
        rusqlite::Connection::open(&p)
            .unwrap()
            .pragma_update(None, "user_version", v)
            .unwrap();
        let e = hub_store::open(&p).expect_err("refused");
        assert!(matches!(e, HubStoreError::Schema(_)), "{e}");
    }
    // An unversioned database that is not empty is refused and left untouched.
    let p = dir.join("unversioned.db");
    rusqlite::Connection::open(&p)
        .unwrap()
        .execute_batch("CREATE TABLE elections (election_id BLOB)")
        .unwrap();
    assert!(matches!(hub_store::open(&p), Err(HubStoreError::Schema(_))));
    let c = rusqlite::Connection::open(&p).unwrap();
    assert_eq!(version(&c), 0);
    let tables: i64 = c
        .query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))
        .unwrap();
    assert_eq!(tables, 1);
}

#[test]
fn schema_8_to_15_are_refused() {
    // Versions of earlier hub schemas: none opens, and the file is left as it was. 16 logs the
    // public form of each package and keeps its ciphertexts apart (`cts`); 17 to 24 migrate it.
    assert_eq!(hub_store::HUB_SCHEMA_VERSION, 24);
    let dir = tmpdir("schema_8_to_15");
    for v in [8i64, 9, 10, 11, 12, 13, 14, 15] {
        let p = dir.join(format!("v{v}.db"));
        drop(hub_store::open(&p).unwrap());
        rusqlite::Connection::open(&p)
            .unwrap()
            .pragma_update(None, "user_version", v)
            .unwrap();
        let e = hub_store::open(&p).expect_err("refused");
        assert!(matches!(e, HubStoreError::Schema(_)), "{e}");
        let kept: i64 = rusqlite::Connection::open(&p)
            .unwrap()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kept, v);
    }
}

#[test]
fn quarantine_holds_the_latest_package_of_a_voter_within_its_bounds() {
    use hub_store::{Hold, QuarantineIn};
    use wardens_protocol::wire::PackageStatus;
    let dir = tmpdir("quarantine");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [7u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let env = |d: u8, v: u8| envelope(&[d; 32], &[v; 32], Some(b"proof".to_vec()));
    // max 3 held, at most 2 per warden not yet offered.
    let hold = |c: &mut rusqlite::Connection, d: u8, v: u8, i: u8| {
        let e = env(d, v);
        let q = QuarantineIn {
            digest: [d; 32],
            voter_id: [v; 32],
            nonce: [d; 32],
            envelope: &e,
            cts: &[vec![d; 1088], vec![d; 1088]],
        };
        hub_store::hold(c, &eid, &q, i, 1, 3, 2).unwrap()
    };
    let held = Hold::Held {
        cancelled: Vec::new(),
    };
    assert_eq!(hold(&mut conn, 1, 1, 2), held);
    assert_eq!(
        hold(&mut conn, 1, 1, 3),
        held,
        "a second NACK adds its index"
    );
    assert_eq!(
        hub_store::package_status(&conn, &eid, &[1; 32]).unwrap(),
        PackageStatus::Quarantined {
            nacked_by: vec![2, 3]
        }
    );
    // Voter 1's newer package cancels its held one, whose bytes go; resending it is a duplicate.
    assert_eq!(
        hold(&mut conn, 2, 1, 3),
        Hold::Held {
            cancelled: vec![[1; 32]]
        }
    );
    assert_eq!(
        hub_store::package_status(&conn, &eid, &[1; 32]).unwrap(),
        PackageStatus::Unknown
    );
    assert!(hub_store::in_quarantine(&conn, &eid, &[1; 32]).unwrap());
    assert_eq!(
        hub_store::held_package(&conn, &bs(&conn), &eid, &[1; 32]).unwrap(),
        None
    );
    // Warden 3 holds 2 (packages 2 and 3): its next NACK holds nothing.
    assert_eq!(hold(&mut conn, 3, 3, 3), held);
    assert_eq!(hold(&mut conn, 4, 4, 3), Hold::WardenCap);
    assert_eq!(hold(&mut conn, 4, 4, 2), held);
    assert_eq!(hold(&mut conn, 5, 5, 4), Hold::Full, "3 held");
    // Offered for re-admission, a package no longer counts against its NACKers' cap.
    hub_store::mark_offered(&conn, &eid, &[[2; 32]]).unwrap();
    assert_eq!(
        hub_store::held_since(&conn, &eid, i64::MAX).unwrap(),
        vec![[2; 32], [3; 32], [4; 32]]
    );
    // Their loading is `held_packages_load_whole_and_cut_by_bytes`: these digests are not
    // their packages', which a load refuses.
    // A complaint rejects a held package for good.
    hub_store::put_complaint(&conn, &eid, 2, &[4; 32], b"c").unwrap();
    assert!(hub_store::reject_held(&conn, &eid, &[4; 32], 2).unwrap());
    assert_eq!(
        hub_store::package_status(&conn, &eid, &[4; 32]).unwrap(),
        PackageStatus::Rejected {
            index: 2,
            proof: b"c".to_vec()
        }
    );
    assert!(!hub_store::reject_held(&conn, &eid, &[4; 32], 3).unwrap());
    assert_eq!(
        hold(&mut conn, 4, 9, 3),
        Hold::Full,
        "a rejected package is not held again"
    );
    // Logging package 2 re-admits it in the commit transaction (a strike for warden 3, its
    // only NACKer) and drops voter 3's held package 3, superseded by package 8.
    let b0 = inflight(
        0,
        [4; 32],
        &[([2; 32], [1; 32], [2; 32]), ([8; 32], [3; 32], [8; 32])],
    );
    let dropped = commit_batch(
        &mut conn,
        &eid,
        &b0,
        &cert(&b0, eid),
        &[50; 32],
        1,
        u32::MAX,
        &[],
    )
    .unwrap();
    assert_eq!(dropped, vec![[3; 32]]);
    let flags = hub_store::warden_flags(&conn, &eid).unwrap();
    assert_eq!(flags.get(&3), Some(&(1, false)));
    assert_eq!(flags.get(&2), None);
    // Warden 3's proof of package 2 comes late: that strike is reversed; a complaint of a
    // warden that did not NACK it reverses nothing.
    assert_eq!(
        hub_store::put_complaint(&conn, &eid, 3, &[2; 32], b"late").unwrap(),
        Put::New
    );
    // Another valid proof replaces it (no Ready signed the first), but is not new: the strike
    // is reversed once.
    assert_eq!(
        hub_store::put_complaint(&conn, &eid, 3, &[2; 32], b"again").unwrap(),
        Put::Replaced
    );
    assert!(hub_store::reverse_strike(&conn, &eid, 3, &[2; 32]).unwrap());
    assert!(!hub_store::reverse_strike(&conn, &eid, 2, &[2; 32]).unwrap());
    assert_eq!(
        hub_store::warden_flags(&conn, &eid).unwrap()[&3],
        (0, false)
    );
    assert!(
        conn.execute("UPDATE warden_flags SET reversed = 0", [])
            .is_err()
    );
    let (state, bytes): (String, Vec<u8>) = conn
        .query_row(
            "SELECT state, package FROM quarantine WHERE pkg_digest = ?1",
            [[2u8; 32].as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!((state.as_str(), bytes.len()), ("readmitted", 0));
    assert!(
        hub_store::held_since(&conn, &eid, i64::MAX)
            .unwrap()
            .is_empty()
    );
    // Flags never go back; a ban is stored.
    hub_store::ban(&conn, &eid, 3).unwrap();
    assert_eq!(hub_store::warden_flags(&conn, &eid).unwrap()[&3], (0, true));
    assert!(
        conn.execute("UPDATE warden_flags SET banned = 0", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE warden_flags SET strikes = 0", [])
            .is_err()
    );
    // Rows are kept; final rows never change; a held row's bytes never change.
    assert!(conn.execute("DELETE FROM quarantine", []).is_err());
    assert!(
        conn.execute(
            "UPDATE quarantine SET state = 'held' WHERE state = 'rejected'",
            []
        )
        .is_err()
    );
    assert_eq!(hold(&mut conn, 6, 6, 4), held);
    for col in ["package", "voter_pk", "voter_sig"] {
        assert!(
            conn.execute(
                &format!("UPDATE quarantine SET {col} = X'00' WHERE state = 'held'"),
                []
            )
            .is_err(),
            "{col}"
        );
    }
}

#[test]
fn the_tally_deadline_is_set_after_the_close_and_only_moves_later() {
    let dir = tmpdir("deadline-trigger");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [7u8; 32];
    ready_election(&conn, eid, [4; 32]);
    assert!(
        hub_store::set_tally_deadline(&conn, &eid, 100).is_err(),
        "not closed"
    );
    hub_store::close_and_store_manifest(&mut conn, &eid, 3).unwrap();
    hub_store::set_tally_deadline(&conn, &eid, 100).unwrap();
    assert!(
        hub_store::set_tally_deadline(&conn, &eid, 100).is_ok(),
        "unchanged"
    );
    assert!(hub_store::set_tally_deadline(&conn, &eid, 99).is_err());
    hub_store::set_tally_deadline(&conn, &eid, 101).unwrap();
}

#[test]
fn readys_complete_with_their_complaints_and_freeze_to_their_union() {
    use wardens_protocol::complaint::{Ready, ReadyEntry, complaint_digest};
    let dir = tmpdir("readys");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    ready_election(&conn, eid, [4; 32]);
    hub_store::close_and_store_manifest(&mut conn, &eid, 1).unwrap();
    // The store keeps what the worker checked; it does not check signatures itself.
    let ready = |index: u8, listed: &[u8]| Ready {
        election_id: eid,
        index,
        batch_count: 0,
        manifest_head: [4; 32],
        unopenable: listed
            .iter()
            .map(|d| ReadyEntry {
                digest: [*d; 32],
                proof_digest: complaint_digest(&[*d, index]),
            })
            .collect(),
        sig: vec![],
    };
    let proof = |d: u8, index: u8| vec![d, index];
    let put = |conn: &rusqlite::Connection, index: u8, d: u8, proof: &[u8]| {
        hub_store::put_complaint(conn, &eid, index, &[d; 32], proof).unwrap()
    };
    let complete = |conn: &rusqlite::Connection, index: u8| {
        hub_store::ready_flags(conn, &eid, index)
            .unwrap()
            .unwrap()
            .0
    };
    // A complaint may come before its Ready; the Ready completes with the last one.
    assert_eq!(put(&conn, 1, 5, &proof(5, 1)), Put::New);
    let (_, done) = hub_store::insert_ready(&mut conn, &ready(1, &[5, 6]), 2).unwrap();
    assert!(!done);
    let first = hub_store::stored_ready(&conn, &eid, 1).unwrap().unwrap().0;
    assert_eq!(
        hub_store::missing_complaints(&conn, &eid, 1).unwrap(),
        vec![[6; 32]]
    );
    // A proof other than the signed one does not complete it, nor does the same one again.
    assert_eq!(put(&conn, 1, 6, b"other"), Put::New);
    assert_eq!(put(&conn, 1, 5, &proof(5, 1)), Put::Kept);
    assert!(!complete(&conn, 1));
    // The signed proof replaces the other one (no Ready signed that) and completes it; a later
    // other proof does not replace the signed one.
    assert_eq!(put(&conn, 1, 6, &proof(6, 1)), Put::Replaced);
    assert!(complete(&conn, 1));
    assert_eq!(put(&conn, 1, 6, b"later"), Put::Kept);
    assert_eq!(
        hub_store::complaint(&conn, &eid, 1, &[6; 32]).unwrap(),
        Some(proof(6, 1))
    );
    assert!(
        hub_store::missing_complaints(&conn, &eid, 1)
            .unwrap()
            .is_empty()
    );
    // The first Ready per warden is kept.
    let (kept, _) = hub_store::insert_ready(&mut conn, &ready(1, &[7]), 3).unwrap();
    assert_eq!(kept, first);
    let (_, done) = hub_store::insert_ready(&mut conn, &ready(2, &[]), 4).unwrap();
    assert!(done);
    for d in [6, 8] {
        put(&conn, 3, d, &proof(d, 3));
    }
    let (_, done) = hub_store::insert_ready(&mut conn, &ready(3, &[6, 8]), 5).unwrap();
    assert!(done);
    // Warden 4 never sends its second proof.
    put(&conn, 4, 6, &proof(6, 4));
    let (_, done) = hub_store::insert_ready(&mut conn, &ready(4, &[6, 8]), 5).unwrap();
    assert!(!done);
    assert_eq!(
        hub_store::complete_readys(&conn, &eid).unwrap(),
        vec![1, 2, 3]
    );
    // X is the union of the complete Ready messages only.
    let set = hub_store::freeze_readys(&mut conn, &eid, 6).unwrap();
    assert_eq!(set.excluded, vec![[5; 32], [6; 32], [8; 32]]);
    assert_eq!(hub_store::freeze_readys(&mut conn, &eid, 7).unwrap(), set);
    assert_eq!(
        hub_store::frozen_ready_indices(&conn, &eid).unwrap(),
        vec![1, 2, 3]
    );
    // No complaint of a frozen Ready can be added or replaced afterwards; others still can.
    assert!(hub_store::put_complaint(&conn, &eid, 3, &[9; 32], &proof(9, 3)).is_err());
    assert!(
        conn.execute(
            "UPDATE complaints SET proof = x'00', proof_digest = x'00' WHERE idx = 3",
            []
        )
        .is_err()
    );
    put(&conn, 4, 9, &proof(9, 4));
    assert!(conn.execute("UPDATE readys SET ready = x'00'", []).is_err());
    assert!(conn.execute("UPDATE readys SET frozen = 0", []).is_err());
    assert!(conn.execute("UPDATE readys SET complete = 0", []).is_err());
    assert!(conn.execute("DELETE FROM readys", []).is_err());
    assert!(conn.execute("DELETE FROM complaints", []).is_err());
    assert!(
        conn.execute("UPDATE complaints SET pkg_digest = x'00'", [])
            .is_err()
    );
    assert!(
        conn.execute("UPDATE ready_entries SET proof_digest = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM ready_entries", []).is_err());
}

#[test]
fn one_tally_message_per_warden_across_partials_and_abstains() {
    use wardens_protocol::tally::{Abstain, PartialResult};
    let dir = tmpdir("one-tally-msg");
    let conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at) VALUES (?1, x'00', x'00', 'tallying', 0)",
        params![eid.as_slice()],
    )
    .unwrap();
    let partial = |index: u8, sig: u8| PartialResult {
        election_id: eid,
        index,
        manifest_head: [1; 32],
        exclusion_digest: [2; 32],
        counted_set_digest: [3; 32],
        sums: vec![4],
        randomness: vec![5],
        sig: vec![sig],
    };
    let abstain = |index: u8| Abstain {
        election_id: eid,
        index,
        manifest_head: [1; 32],
        exclusion_digest: [2; 32],
        sig: vec![6],
    };
    let conflict = |r: Result<bool, HubStoreError>| matches!(r, Err(HubStoreError::Conflict(_)));
    // Index 1: partial first; the same bytes again are a no-op, anything else a conflict.
    assert!(hub_store::insert_partial(&conn, &partial(1, 0), 1).unwrap());
    assert!(!hub_store::insert_partial(&conn, &partial(1, 0), 2).unwrap());
    assert!(conflict(hub_store::insert_partial(
        &conn,
        &partial(1, 7),
        3
    )));
    assert!(conflict(hub_store::insert_abstain(&conn, &abstain(1))));
    // Index 2: abstain first.
    assert!(hub_store::insert_abstain(&conn, &abstain(2)).unwrap());
    assert!(conflict(hub_store::insert_partial(
        &conn,
        &partial(2, 0),
        4
    )));
    // Index 3: a rejected partial is a published message too.
    hub_store::insert_rejected(&conn, &partial(3, 0), "does not open", 5).unwrap();
    assert!(conflict(hub_store::insert_abstain(&conn, &abstain(3))));
    let r: Vec<(u8, u8)> = ["partials", "abstains"]
        .iter()
        .enumerate()
        .flat_map(|(t, table)| {
            conn.prepare(&format!("SELECT idx FROM {table} ORDER BY idx"))
                .unwrap()
                .query_map([], |r| r.get::<_, u8>(0))
                .unwrap()
                .map(move |i| (t as u8, i.unwrap()))
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(r, vec![(0, 1), (1, 2)]);
}

#[test]
fn live_election_caps_count_only_non_terminal_elections() {
    use wardens_protocol::params::{ElectionParams, Eligibility, PARAMS_VERSION};
    let dir = tmpdir("live-caps");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let params = |id: u8, organizer: u8| ElectionParams {
        version: PARAMS_VERSION,
        election_id: [id; 32],
        organizer_nonce: [0; 32],
        nu: 1,
        theta: 1,
        quorum_q: 1,
        num_fields: 1,
        max_value: 1,
        start: 0,
        end: 1,
        flags: 0,
        organizer_pk: vec![organizer; 8],
        eligibility: Eligibility::Census {
            root: [0; 32],
            size: 0,
        },
        ballot_rules: [0; 32],
        committee: vec![[1; 32]],
    };
    let caps = hub_store::LiveCaps {
        per_organizer: 2,
        total: 3,
    };
    let mut insert = |id: u8, organizer: u8| {
        hub_store::insert_election(
            &mut conn,
            &params(id, organizer),
            b"sig",
            &[],
            b"p",
            0,
            caps,
        )
    };
    insert(1, 0xA).unwrap();
    insert(2, 0xA).unwrap();
    assert!(matches!(insert(3, 0xA), Err(HubStoreError::LiveCap(_))));
    insert(3, 0xB).unwrap();
    assert!(matches!(insert(4, 0xC), Err(HubStoreError::LiveCap(_))));
    assert!(matches!(insert(1, 0xC), Err(HubStoreError::LiveCap(_))));
    // A terminal election frees both its slots.
    drop(insert);
    conn.execute(
        "UPDATE elections SET state = ?2 WHERE election_id = ?1",
        params![[1u8; 32].as_slice(), ElectionState::Finished.as_db_str()],
    )
    .unwrap();
    hub_store::insert_election(&mut conn, &params(4, 0xA), b"sig", &[], b"p", 0, caps).unwrap();
    assert!(matches!(
        hub_store::insert_election(&mut conn, &params(4, 0xC), b"sig", &[], b"p", 0, caps),
        Err(HubStoreError::LiveCap(_))
    ));
    // SPEC.md "Ballot policy": stored with its election, written once and never deleted (audit
    // core), terminal elections included.
    let one = [1u8; 32];
    assert_eq!(
        hub_store::stored_policy(&conn, &one).unwrap(),
        Some(b"p".to_vec())
    );
    assert!(
        conn.execute("UPDATE election_policies SET policy = x'00'", [])
            .is_err()
    );
    assert!(conn.execute("DELETE FROM election_policies", []).is_err());
    assert_eq!(hub_store::stored_policy(&conn, &[9; 32]).unwrap(), None);
}

#[test]
fn replays_and_quarantined_nonces_are_found_before_admission() {
    use hub_store::ReplayKey;
    use wardens_protocol::package::BallotEnvelope;
    let dir = tmpdir("replays");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    ready_election(&conn, eid, [1; 32]);
    let b0 = inflight(0, [1; 32], &[([10; 32], [20; 32], [30; 32])]);
    commit_batch(&mut conn, &eid, &b0, &cert(&b0, eid), &[50; 32], 1, 99, &[]).unwrap();
    // Package 11 of voter 21, nonce 31, is held; a rejected or dropped row keeps the same.
    let env = BallotEnvelope {
        version: wardens_protocol::package::ENVELOPE_VERSION,
        package: vec![11; 8],
        voter_pk: vec![1],
        voter_sig: vec![2],
        validity_proof: Some(vec![3]),
        csp_sig: None,
    };
    let q = hub_store::QuarantineIn {
        digest: [11; 32],
        voter_id: [21; 32],
        nonce: [31; 32],
        envelope: &env,
        cts: &[],
    };
    hub_store::hold(&mut conn, &eid, &q, 1, 0, 10, 10).unwrap();
    let key = |position: u32, d: u8, v: u8, n: u8| ReplayKey {
        position,
        digest: [d; 32],
        voter_id: [v; 32],
        nonce: [n; 32],
        cast_at: u64::MAX,
    };
    let keys = [
        key(0, 10, 20, 30), // logged
        key(1, 12, 20, 30), // logged (voter, nonce), other package
        key(2, 11, 21, 31), // held
        key(3, 13, 21, 31), // held (voter, nonce), other package
        key(4, 14, 21, 32), // the held voter with a fresh nonce
        key(5, 15, 25, 35), // new
    ];
    assert_eq!(
        hub_store::replay_refusals(&conn, &eid, &keys).unwrap(),
        vec![
            (0, AdmissionError::DuplicatePackage),
            (1, AdmissionError::ReusedNonce),
            (2, AdmissionError::DuplicatePackage),
            (3, AdmissionError::ReusedNonce),
        ]
    );
    assert!(!hub_store::nonce_in_quarantine(&conn, &eid, &[21; 32], &[31; 32], &[11; 32]).unwrap());
    assert!(hub_store::nonce_in_quarantine(&conn, &eid, &[21; 32], &[31; 32], &[13; 32]).unwrap());
}

/// A pooled read whose caller is dropped mid-read keeps its seat until its connection is
/// back: reads started right after never find the pool empty.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cancelled_pooled_read_holds_its_seat_until_its_connection_is_back() {
    use std::time::Duration;
    let dir = tmpdir("read-pool-cancel");
    let path = dir.join("hub.db");
    let writer = hub_store::open(&path).unwrap();
    let readers = (0..2)
        .map(|_| hub_store::open_reader(&path).unwrap())
        .collect();
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let db = hub_store::Db::with_readers(writer, readers, dead);
    for round in 0..20 {
        for _ in 0..2 {
            let slow = db.query(|c| {
                std::thread::sleep(Duration::from_millis(30));
                hub_store::election_state(c, &[0; 32])
            });
            assert!(
                tokio::time::timeout(Duration::from_millis(2), slow)
                    .await
                    .is_err()
            );
        }
        let reads = (0..4).map(|_| db.query(|c| hub_store::election_state(c, &[0; 32])));
        for r in futures_util::future::join_all(reads).await {
            assert!(r.is_ok(), "round {round}: {r:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pooled_reads_never_wait_for_the_writer() {
    let dir = tmpdir("read-pool");
    let path = dir.join("hub.db");
    let writer = hub_store::open(&path).unwrap();
    let readers = vec![hub_store::open_reader(&path).unwrap()];
    let dead = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let db = hub_store::Db::with_readers(writer, readers, dead);
    let eid = [5u8; 32];
    // The writer is busy for a while (a long transaction on the single writing connection).
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let w = db.clone();
    let write = tokio::spawn(async move {
        w.write(move |c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO elections (election_id, params, organizer_sig, state, created_at) VALUES (?1, x'00', x'00', 'ready', 0)",
                params![eid.as_slice()],
            )?;
            started_tx.send(()).unwrap();
            std::thread::sleep(std::time::Duration::from_secs(2));
            tx.commit()?;
            Ok(())
        })
        .await
    });
    tokio::task::spawn_blocking(move || started_rx.recv().unwrap())
        .await
        .unwrap();
    let t = std::time::Instant::now();
    let seen = db
        .query(move |c| hub_store::election_state(c, &eid))
        .await
        .unwrap();
    assert!(
        t.elapsed() < std::time::Duration::from_secs(1),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(seen, None, "the reader sees the last commit only");
    write.await.unwrap().unwrap();
    let seen = db
        .query(move |c| hub_store::election_state(c, &eid))
        .await
        .unwrap();
    assert_eq!(seen, Some(ElectionState::Ready));
}

/// SPEC.md "Sizing under load": an election worker's read waits for neither the writer nor the
/// HTTP routes' readers, sees what the worker wrote before it, and is one snapshot, as when it
/// ran between two writer jobs.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_worker_read_waits_for_no_one_and_is_one_snapshot() {
    use std::sync::mpsc::channel;
    use std::time::Duration;
    let path = tmpdir("worker-pool").join("hub.db");
    let writer = hub_store::open(&path).unwrap();
    let reader = || vec![hub_store::open_reader(&path).unwrap()];
    let db =
        hub_store::Db::with_readers(writer, reader(), Arc::default()).with_worker_readers(reader());
    let insert = |c: &rusqlite::Connection, e: u8| {
        c.execute(
            "INSERT INTO elections (election_id, params, organizer_sig, state, created_at)
             VALUES (?1, x'00', x'00', 'ready', 0)",
            [[e; 32].as_slice()],
        )
        .map(drop)
        .map_err(HubStoreError::from)
    };
    let count = |c: &rusqlite::Connection| -> Result<i64, HubStoreError> {
        Ok(c.query_row("SELECT count(*) FROM elections", [], |r| r.get(0))?)
    };
    let _http = db.hold_readers().await.unwrap();
    db.write(move |c| insert(c, 1)).await.unwrap();
    // The read below starts and ends while this job holds the writer.
    let (held_tx, held) = channel();
    let (end, end_rx) = channel::<()>();
    let w = db.clone();
    let busy = tokio::spawn(async move {
        w.write(move |_| {
            held_tx.send(()).unwrap();
            let _ = end_rx.recv();
            Ok(())
        })
        .await
    });
    tokio::task::spawn_blocking(move || held.recv().unwrap())
        .await
        .unwrap();
    let seen = tokio::time::timeout(Duration::from_secs(20), db.worker_query(count))
        .await
        .expect("the read waited for the writer or an HTTP reader");
    assert_eq!(seen.unwrap(), 1, "the awaited write is seen");
    end.send(()).unwrap();
    busy.await.unwrap().unwrap();
    // A commit between two statements of one read is not seen by the second.
    let (first_tx, first) = channel();
    let (go, go_rx) = channel::<()>();
    let r = db.clone();
    let read = tokio::spawn(async move {
        r.worker_query(move |c| {
            let before = count(c)?;
            first_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            Ok((before, count(c)?))
        })
        .await
    });
    tokio::task::spawn_blocking(move || first.recv().unwrap())
        .await
        .unwrap();
    db.write(move |c| insert(c, 2)).await.unwrap();
    go.send(()).unwrap();
    assert_eq!(read.await.unwrap().unwrap(), (1, 1));
    assert_eq!(db.worker_query(count).await.unwrap(), 2);
}

/// A package of `params` with random canonical commitments: all the commitment sums read.
fn synthetic_package(params: &ElectionParams, voter: u8, nonce: u8, seed: u64) -> Vec<u8> {
    use wardens_crypto::lattice::{Commitment, T0_LEN};
    let mut rng = common::rng(seed);
    let mut fps = |n: usize| (0..n).map(|_| Fp::random(&mut rng)).collect::<Vec<_>>();
    let nu = usize::from(params.nu);
    let ct = Ciphertext::from_slice(&[voter; CT_LEN]).unwrap();
    Package {
        election_id: params.election_id,
        voter_id: [voter; 32],
        nonce: [nonce; 32],
        weight: 1,
        cast_at: 1,
        cds: vec![kem_ct_digest(&ct); nu],
        commitments: (0..nu)
            .map(|_| Commitment {
                t0: fps(T0_LEN),
                t1: fps(usize::from(params.num_fields)),
            })
            .collect(),
    }
    .to_bytes()
}

/// A batch in flight of real package bytes.
fn package_batch(batch_no: u32, prev_head: [u8; 32], packages: &[Vec<u8>]) -> InFlight {
    let headers: Vec<_> = packages
        .iter()
        .map(|p| {
            (
                pkg_digest(p),
                p[33..65].try_into().unwrap(),
                p[65..97].try_into().unwrap(),
            )
        })
        .collect();
    let mut inf = inflight(batch_no, prev_head, &headers);
    for (pos, p) in packages.iter().enumerate() {
        let env = BallotEnvelope {
            package: p.clone(),
            ..envelope_of(&inf.batch.digests[pos])
        };
        set_envelope(&mut inf, pos, env);
    }
    inf
}

/// The close's sums, the running sums of the log less its superseded and excluded packages,
/// equal the sums of the counted packages added from scratch; running sums that miss a
/// committed batch are refused.
#[test]
fn counted_sums_from_the_running_sums_equal_the_sums_from_scratch() {
    let dir = tmpdir("running_sums");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let params = common::Org::new(3, &common::ElectionSpec::new(3, 2, 2, 2, 4)).params;
    let eid = params.election_id;
    ready_election(&conn, eid, [0; 32]);
    // Voter 1 revotes twice, voter 2 once; voter 4's last package is excluded.
    let batches: [&[(u8, u8)]; 3] = [
        &[(1, 1), (2, 1), (3, 1)],
        &[(1, 2), (4, 1)],
        &[(2, 2), (1, 3)],
    ];
    let (mut head, mut seed) = ([0; 32], 0);
    let mut running = CommitmentSums::new(&params);
    let mut stale = Vec::new();
    for (n, batch) in batches.iter().enumerate() {
        let packages: Vec<Vec<u8>> = batch
            .iter()
            .map(|&(v, nonce)| {
                seed += 1;
                synthetic_package(&params, v, nonce, seed)
            })
            .collect();
        stale = running.encode();
        for p in &packages {
            running.add(&parse_package(&params, p).unwrap()).unwrap();
        }
        let inf = package_batch(n as u32, head, &packages);
        let next = [n as u8 + 60; 32];
        let sums = running.encode();
        commit_batch(&mut conn, &eid, &inf, &cert(&inf, eid), &next, 1, 99, &sums).unwrap();
        head = next;
    }
    let logged = hub_store::logged_packages(&conn, &eid).unwrap();
    let excluded: BTreeSet<_> = [logged[4].digest].into();
    let counted = counted_set(&params, &logged, &excluded).unwrap();
    assert_eq!(counted.len(), 3, "voters 1, 2 and 3");
    let mut scratch = CommitmentSums::new(&params);
    hub_store::counted_package_bytes(&conn, &bs(&conn), &eid, &counted, |b| {
        scratch.add(&parse_package(&params, b).unwrap()).unwrap();
        Ok(())
    })
    .unwrap();
    let sums = hub_store::counted_sums(&conn, &bs(&conn), &params, &counted).unwrap();
    assert_eq!(sums.count(), 3);
    assert_eq!(sums.encode(), scratch.encode());
    assert_eq!(
        CommitmentSums::decode(&params, &sums.encode())
            .unwrap()
            .encode(),
        scratch.encode()
    );

    conn.execute("UPDATE running_sums SET sums = ?1", [&stale])
        .unwrap();
    assert!(matches!(
        hub_store::counted_sums(&conn, &bs(&conn), &params, &counted),
        Err(HubStoreError::Corrupt(_))
    ));
}

/// [`envelope`] whose package is long enough to carry `cast_at` in its header.
fn envelope_cast_at(d: u8, v: u8, cast_at: u64) -> BallotEnvelope {
    use wardens_protocol::package::{CAST_AT_RANGE, HEADER_LEN};
    let mut e = envelope(&[d; 32], &[v; 32], Some(b"proof".to_vec()));
    e.package.resize(HEADER_LEN, 0);
    e.package[CAST_AT_RANGE].copy_from_slice(&cast_at.to_le_bytes());
    e
}

/// SPEC.md "Ballot order": a voter keeps at most one held package. A package cast no earlier
/// drops the held one; one cast earlier than the held one (NACKed after a later package of its
/// batch) is dropped at once; logging drops held packages cast no later than the logged one.
#[test]
fn a_voter_keeps_at_most_one_held_package() {
    use wardens_hub::store::{Hold, QuarantineIn};
    use wardens_protocol::wire::PackageStatus;
    let dir = tmpdir("cast-at-quarantine");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [8u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let hold = |c: &mut rusqlite::Connection, d: u8, v: u8, at: u64| {
        let e = envelope_cast_at(d, v, at);
        let q = QuarantineIn {
            digest: [d; 32],
            voter_id: [v; 32],
            nonce: [d; 32],
            envelope: &e,
            cts: &[],
        };
        hub_store::hold(c, &eid, &q, 1, 1, 10, 10).unwrap()
    };
    let held = |c: &rusqlite::Connection, d: u8| {
        matches!(
            hub_store::package_status(c, &eid, &[d; 32]).unwrap(),
            PackageStatus::Quarantined { .. }
        )
    };
    let held_of = |c: &rusqlite::Connection, v: u8| -> i64 {
        c.query_row(
            "SELECT COUNT(*) FROM quarantine WHERE voter_id = ?1 AND state = 'held'",
            [[v; 32].as_slice()],
            |r| r.get(0),
        )
        .unwrap()
    };
    let kept = Hold::Held {
        cancelled: Vec::new(),
    };
    // Voter 1: package 1 cast at 200 is held; package 2, cast at 100 and held after it, is
    // dropped at once; package 3 cast at 200 drops package 1.
    assert_eq!(hold(&mut conn, 1, 1, 200), kept);
    assert_eq!(
        hold(&mut conn, 2, 1, 100),
        Hold::Held {
            cancelled: vec![[2; 32]]
        }
    );
    assert!(held(&conn, 1) && !held(&conn, 2));
    assert!(hub_store::in_quarantine(&conn, &eid, &[2; 32]).unwrap());
    assert_eq!(held_of(&conn, 1), 1);
    assert_eq!(
        hold(&mut conn, 3, 1, 200),
        Hold::Held {
            cancelled: vec![[1; 32]]
        }
    );
    assert_eq!(held_of(&conn, 1), 1);
    // A parked package follows the same rule.
    let e = envelope_cast_at(4, 1, 150);
    let q = QuarantineIn {
        digest: [4; 32],
        voter_id: [1; 32],
        nonce: [4; 32],
        envelope: &e,
        cts: &[],
    };
    assert_eq!(
        hub_store::park(&mut conn, &eid, &q, 2, 1).unwrap(),
        vec![[4; 32]]
    );
    assert!(held(&conn, 3) && !held(&conn, 4));
    assert_eq!(held_of(&conn, 1), 1);
    // Voter 2: package 5 cast at 300 is held; logging package 6, cast at 250 in the batch
    // it was taken out of, keeps it.
    assert_eq!(hold(&mut conn, 5, 2, 300), kept);
    let mut b0 = inflight(0, [4; 32], &[([6; 32], [2; 32], [6; 32])]);
    set_envelope(&mut b0, 0, envelope_cast_at(6, 2, 250));
    let dropped = commit_batch(
        &mut conn,
        &eid,
        &b0,
        &cert(&b0, eid),
        &[50; 32],
        1,
        u32::MAX,
        &[],
    )
    .unwrap();
    assert!(dropped.is_empty(), "{dropped:?}");
    assert!(held(&conn, 5));
    // The logged package keeps its cast_at for the counted set.
    let log = hub_store::logged_packages(&conn, &eid).unwrap();
    assert_eq!((log[0].digest, log[0].cast_at), ([6; 32], 250));
    // Logging package 7 of voter 2, cast at 300, drops it.
    let mut b1 = inflight(1, [50; 32], &[([7; 32], [2; 32], [7; 32])]);
    set_envelope(&mut b1, 0, envelope_cast_at(7, 2, 300));
    let dropped = commit_batch(
        &mut conn,
        &eid,
        &b1,
        &cert(&b1, eid),
        &[51; 32],
        2,
        u32::MAX,
        &[],
    )
    .unwrap();
    assert_eq!(dropped, vec![[5; 32]]);
}

/// SPEC.md "Ballot order": admission refuses a package cast before its voter's latest logged
/// or held one (`CastAtBehind` with that bound); ties pass. The unauthenticated pre-check sees
/// the log only, and the commit refuses what the log outranks.
#[test]
fn a_package_cast_before_its_voters_logged_or_held_one_is_refused() {
    use wardens_hub::store::{HubStoreError, QuarantineIn, ReplayKey};
    use wardens_protocol::wire::AdmissionError;
    let dir = tmpdir("cast-at-behind");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let behind = |min| AdmissionError::CastAtBehind { min };
    // Voter 1 has package 1 logged at 200; voter 2 has package 2 held at 300.
    let mut b0 = inflight(0, [4; 32], &[([1; 32], [1; 32], [1; 32])]);
    set_envelope(&mut b0, 0, envelope_cast_at(1, 1, 200));
    commit_batch(&mut conn, &eid, &b0, &cert(&b0, eid), &[50; 32], 1, 9, &[]).unwrap();
    let e = envelope_cast_at(2, 2, 300);
    let q = QuarantineIn {
        digest: [2; 32],
        voter_id: [2; 32],
        nonce: [2; 32],
        envelope: &e,
        cts: &[],
    };
    hub_store::hold(&mut conn, &eid, &q, 1, 1, 10, 10).unwrap();
    let (v1, v2, v3) = ([1u8; 32], [2u8; 32], [3u8; 32]);
    // Positions: voter 1 at 199 (behind), 200 (tie), voter 2 at 299 (behind its held one),
    // voter 3 at 50 then 40 (behind position 4), voter 1 at 250 then 210 (behind position 6).
    let voters = [v1, v1, v2, v3, v3, v1, v1];
    let casts = [199, 200, 299, 50, 40, 250, 210];
    assert_eq!(
        hub_store::cast_at_refusals(&conn, &eid, &voters, &casts).unwrap(),
        vec![
            (0, behind(200)),
            (2, behind(300)),
            (4, behind(50)),
            (6, behind(250))
        ]
    );
    // The pre-check before any signature: the log's bound only, never a held package's.
    let key = |position: u32, v: [u8; 32], cast_at: u64| ReplayKey {
        position,
        digest: [100 + position as u8; 32],
        voter_id: v,
        nonce: [100 + position as u8; 32],
        cast_at,
    };
    let keys = [key(0, v1, 199), key(1, v1, 200), key(2, v2, 1)];
    assert_eq!(
        hub_store::replay_refusals(&conn, &eid, &keys).unwrap(),
        vec![(0, behind(200))]
    );
    // The commit refuses a package its voter's logged one outranks, and logs nothing.
    let mut b1 = inflight(1, [50; 32], &[([3; 32], [1; 32], [3; 32])]);
    set_envelope(&mut b1, 0, envelope_cast_at(3, 1, 150));
    let r = commit_batch(&mut conn, &eid, &b1, &cert(&b1, eid), &[51; 32], 2, 9, &[]);
    assert!(
        matches!(r, Err(HubStoreError::CastAtBehind { digest, min: 200 }) if digest == [3; 32]),
        "{r:?}"
    );
    assert_eq!(hub_store::logged_packages(&conn, &eid).unwrap().len(), 1);
    // What the quarantine retains: one held package and its stored bytes, its body's.
    let (n, bytes) = hub_store::held_retained(&conn, &eid).unwrap();
    assert_eq!(n, 1);
    let e = envelope_cast_at(2, 2, 300);
    let public = BallotEnvelope {
        validity_proof: None,
        ..e
    };
    let size = wardens_protocol::wire::encode(&public).unwrap().len() + b"proof".len();
    assert_eq!(bytes, size as u64);
}

/// The stored counted-set tree serves the proofs the in-memory tree gives, across row chunks,
/// and is written once.
#[test]
fn counted_proofs_come_from_the_stored_tree() {
    use wardens_protocol::counted::CountedTree;
    use wardens_protocol::tally::CommitmentSums;
    let dir = tmpdir("counted_tree");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [7u8; 32];
    conn.execute(
        "INSERT INTO elections (election_id, params, organizer_sig, state, created_at, genesis) VALUES (?1, x'00', x'00', 'tallying', 0, ?2)",
        params![eid.as_slice(), [4u8; 32].as_slice()],
    ).unwrap();
    assert_eq!(
        hub_store::counted_proof(&conn, &eid, &[1; 32]).unwrap(),
        None
    );
    let n = 2 * hub_store::COUNTED_CHUNK + 452;
    let leaves: Vec<[u8; 32]> = (0..n as u64)
        .map(|i| wardens_crypto::h("hub-store-test", &[&i.to_le_bytes()]))
        .collect();
    let tree = CountedTree::new(leaves.iter().copied());
    let sums = CommitmentSums::from_parts(Vec::new(), n as u64);
    hub_store::insert_freeze(&mut conn, &eid, &tree, &sums, None).unwrap();
    // A second store keeps the first.
    let other = CountedTree::new(leaves[1..].iter().copied());
    hub_store::insert_freeze(&mut conn, &eid, &other, &sums, None).unwrap();
    assert!(hub_store::has_freeze(&conn, &eid).unwrap());
    assert_eq!(
        hub_store::stored_sums(&conn, &eid).unwrap(),
        Some(sums.encode())
    );
    let sorted = &tree.levels()[0];
    let c = hub_store::COUNTED_CHUNK;
    let mut receipts: Vec<[u8; 32]> = [0, 1, c - 1, c, c + 1, 2 * c - 1, 2 * c, n - 1]
        .iter()
        .map(|&k| sorted[k])
        .collect();
    let mut gap = sorted[c - 1];
    gap[31] ^= 1;
    receipts.extend([[0; 32], [0xff; 32], gap]);
    for r in &receipts {
        let proof = hub_store::counted_proof(&conn, &eid, r).unwrap().unwrap();
        assert_eq!(proof, tree.prove(r));
        let member = proof.verify(&eid, n as u64, &tree.digest(&eid), r).unwrap();
        assert_eq!(member, sorted.contains(r));
    }
    for sql in [
        "UPDATE counted_tree SET nodes = x'00'",
        "DELETE FROM counted_tree",
        "UPDATE freezes SET sums = x'00'",
    ] {
        assert!(conn.execute(sql, []).is_err(), "{sql}");
    }
}

/// The ciphertexts the hub holds of election `eid`.
fn cts_of(conn: &rusqlite::Connection, eid: &[u8; 32]) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM cts WHERE election_id = ?1",
        [eid.as_slice()],
        |r| r.get(0),
    )
    .unwrap()
}

/// Holds package `d` of voter `v`, cast at `at`, with ciphertexts `[d; 1088]` for two wardens.
fn hold_with_cts(conn: &mut rusqlite::Connection, eid: &[u8; 32], d: u8, v: u8, at: u64) {
    let e = envelope_cast_at(d, v, at);
    let cts = vec![vec![d; 1088], vec![d.wrapping_add(1); 1088]];
    let q = hub_store::QuarantineIn {
        digest: [d; 32],
        voter_id: [v; 32],
        nonce: [d; 32],
        envelope: &e,
        cts: &cts,
    };
    hub_store::hold(conn, eid, &q, 1, 1, 10, 10).unwrap();
}

/// [`hold_with_cts`] under the package's real `pkg-digest`, which a load checks; returns it.
fn hold_real_with_cts(
    conn: &mut rusqlite::Connection,
    eid: &[u8; 32],
    d: u8,
    v: u8,
    at: u64,
) -> [u8; 32] {
    let e = envelope_cast_at(d, v, at);
    let cts = vec![vec![d; 1088], vec![d.wrapping_add(1); 1088]];
    let digest = wardens_protocol::package::pkg_digest(&e.package);
    let q = hub_store::QuarantineIn {
        digest,
        voter_id: [v; 32],
        nonce: [d; 32],
        envelope: &e,
        cts: &cts,
    };
    hub_store::hold(conn, eid, &q, 1, 1, 10, 10).unwrap();
    digest
}

/// SPEC.md "Custody": a held package's ciphertexts go when it is rejected or dropped and stay when
/// it is re-admitted; an election's go in the transaction that records its terminal state,
/// `Failed` or `Finished`, overwritten in the file and journal; and none is written afterwards.
#[test]
fn ciphertexts_go_with_the_terminal_state_and_never_come_back() {
    use wardens_protocol::state::FailReason;
    use wardens_protocol::tally::{Consistency, ElectionResult};
    let dir = tmpdir("cts_lifecycle");
    let path = dir.join("hub.db");
    let mut conn = hub_store::open(&path).unwrap();
    let (failed, finished) = ([20u8; 32], [21u8; 32]);
    ready_election(&conn, failed, [4; 32]);
    ready_election(&conn, finished, [4; 32]);
    // Rejected and dropped: gone; held: kept.
    hold_with_cts(&mut conn, &failed, 1, 1, 200);
    hold_with_cts(&mut conn, &failed, 2, 2, 200);
    hold_with_cts(&mut conn, &failed, 3, 3, 200);
    assert_eq!(cts_of(&conn, &failed), 6);
    assert!(hub_store::reject_held(&conn, &failed, &[1; 32], 1).unwrap());
    hold_with_cts(&mut conn, &failed, 4, 2, 300);
    assert_eq!(cts_of(&conn, &failed), 4, "1 rejected, 2 dropped by 4");
    // Re-admitted and logged: kept.
    let inf = inflight(0, [4; 32], &[([3; 32], [3; 32], [3; 32])]);
    commit_batch(
        &mut conn,
        &failed,
        &inf,
        &cert(&inf, failed),
        &[5; 32],
        1,
        99,
        &[],
    )
    .unwrap();
    assert_eq!(cts_of(&conn, &failed), 4);
    let bytes = |p: &std::path::Path| -> Vec<u8> {
        ["", "-wal"]
            .iter()
            .filter_map(|s| std::fs::read(format!("{}{s}", p.display())).ok())
            .flatten()
            .collect()
    };
    assert!(bytes(&path).windows(1088).any(|w| w == [3; 1088]));
    hub_store::fail(&mut conn, &failed, FailReason::TallyTimeout).unwrap();
    assert_eq!(cts_of(&conn, &failed), 0);
    assert!(hub_store::truncate_wal(&mut conn).unwrap());
    for d in [3u8, 4, 5] {
        assert!(!bytes(&path).windows(1088).any(|w| w == [d; 1088]), "{d}");
    }
    // Finished, from Tallying.
    hold_with_cts(&mut conn, &finished, 7, 7, 200);
    conn.execute(
        "UPDATE elections SET state = 'tallying' WHERE election_id = ?1",
        [finished.as_slice()],
    )
    .unwrap();
    assert_eq!(cts_of(&conn, &finished), 2);
    let result = ElectionResult {
        election_id: finished,
        tally: vec![],
        consistency: Consistency::NoCrossCheck,
    };
    hub_store::finish(&mut conn, &finished, &result).unwrap();
    assert_eq!(cts_of(&conn, &finished), 0);
    // The lifecycle gate: a delayed hold or commit of a terminal election writes nothing.
    let e = envelope_cast_at(9, 9, 200);
    let cts = vec![vec![9; 1088]];
    let q = hub_store::QuarantineIn {
        digest: [9; 32],
        voter_id: [9; 32],
        nonce: [9; 32],
        envelope: &e,
        cts: &cts,
    };
    assert!(hub_store::hold(&mut conn, &failed, &q, 1, 1, 10, 10).is_err());
    assert!(
        conn.execute(
            "INSERT INTO cts (election_id, pkg_digest, idx, ct) VALUES (?1, ?2, 1, ?3)",
            params![finished.as_slice(), [9u8; 32].as_slice(), vec![9u8; 1088]],
        )
        .is_err()
    );
    assert_eq!(cts_of(&conn, &failed) + cts_of(&conn, &finished), 0);
}

/// Kill test of the lifecycle gate above: the late raw insert into a finished election is
/// refused, and written once the trigger `cts_live_only` is gone, so the refusal is the gate's.
#[test]
fn without_the_gate_a_late_ciphertext_is_written() {
    let dir = tmpdir("cts_gate_kill");
    let conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let finished = [24u8; 32];
    ready_election(&conn, finished, [4; 32]);
    conn.execute(
        "UPDATE elections SET state = 'finished' WHERE election_id = ?1",
        [finished.as_slice()],
    )
    .unwrap();
    let insert = || {
        conn.execute(
            "INSERT INTO cts (election_id, pkg_digest, idx, ct) VALUES (?1, ?2, 1, ?3)",
            params![finished.as_slice(), [9u8; 32].as_slice(), vec![9u8; 1088]],
        )
    };
    assert!(insert().is_err());
    conn.execute_batch("DROP TRIGGER cts_live_only").unwrap();
    insert().unwrap();
    assert_eq!(cts_of(&conn, &finished), 1);
}

/// Kill test of the rejection above: a rejected package's two ciphertexts go, and stay once the
/// trigger `cts_gone_when_not_held` is gone, so the deletion is the trigger's.
#[test]
fn without_the_trigger_a_rejected_package_keeps_its_ciphertexts() {
    let dir = tmpdir("cts_not_held_kill");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [25u8; 32];
    ready_election(&conn, eid, [4; 32]);
    hold_with_cts(&mut conn, &eid, 1, 1, 200);
    hold_with_cts(&mut conn, &eid, 2, 2, 200);
    assert!(hub_store::reject_held(&conn, &eid, &[1; 32], 1).unwrap());
    assert_eq!(cts_of(&conn, &eid), 2);
    conn.execute_batch("DROP TRIGGER cts_gone_when_not_held")
        .unwrap();
    assert!(hub_store::reject_held(&conn, &eid, &[2; 32], 1).unwrap());
    assert_eq!(
        cts_of(&conn, &eid),
        2,
        "the rejected package's two rows stay"
    );
}

/// Refuses, on `conn`, the WAL checkpoint and the `secure_delete` restore that follow a
/// ciphertext deletion: an injected housekeeping failure after the commit.
fn deny_housekeeping(conn: &mut rusqlite::Connection) {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    conn.authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
        AuthAction::Pragma {
            pragma_name: "wal_checkpoint",
            ..
        } => Authorization::Deny,
        AuthAction::Pragma {
            pragma_name: "secure_delete",
            pragma_value: Some(v),
        } if v.eq_ignore_ascii_case("off") => Authorization::Deny,
        _ => Authorization::Allow,
    }))
    .unwrap();
}

fn state_in(path: &std::path::Path, eid: &[u8; 32]) -> String {
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.query_row(
        "SELECT state FROM elections WHERE election_id = ?1",
        [eid.as_slice()],
        |r| r.get(0),
    )
    .unwrap()
}

/// SPEC.md "Secrets and backups": a reader that keeps the WAL from truncating, or a failed
/// checkpoint or `secure_delete` restore, leaves the committed terminal state and its deletion
/// as they are, and the transition is reported done.
#[test]
fn a_terminal_state_stands_whatever_the_wal_checkpoint_gives() {
    use wardens_protocol::state::FailReason;
    use wardens_protocol::tally::{Consistency, ElectionResult};
    let dir = tmpdir("cts_checkpoint");
    let path = dir.join("hub.db");
    let mut conn = hub_store::open(&path).unwrap();
    conn.busy_timeout(std::time::Duration::from_millis(50))
        .unwrap();
    let (failed, finished) = ([26u8; 32], [27u8; 32]);
    ready_election(&conn, failed, [4; 32]);
    ready_election(&conn, finished, [4; 32]);
    hold_with_cts(&mut conn, &failed, 1, 1, 200);
    hold_with_cts(&mut conn, &finished, 2, 2, 200);
    // A pooled read in progress: its snapshot keeps the WAL from truncating.
    let reader = hub_store::open_reader(&path).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let held: i64 = reader
        .query_row("SELECT COUNT(*) FROM cts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(held, 4);
    let state = hub_store::fail(&mut conn, &failed, FailReason::TallyTimeout).unwrap();
    assert_eq!(state, ElectionState::Failed(FailReason::TallyTimeout));
    assert!(
        !hub_store::truncate_wal(&mut conn).unwrap(),
        "the reader keeps the WAL"
    );
    let secure: i64 = conn
        .query_row("PRAGMA secure_delete", [], |r| r.get(0))
        .unwrap();
    assert_eq!(secure, 0);
    drop(reader);
    assert_eq!(cts_of(&conn, &failed), 0);
    // A checkpoint error and a failed restore after the commit.
    conn.execute(
        "UPDATE elections SET state = 'tallying' WHERE election_id = ?1",
        [finished.as_slice()],
    )
    .unwrap();
    deny_housekeeping(&mut conn);
    let result = ElectionResult {
        election_id: finished,
        tally: vec![],
        consistency: Consistency::NoCrossCheck,
    };
    hub_store::finish(&mut conn, &finished, &result).unwrap();
    drop(conn);
    assert_eq!(state_in(&path, &failed), "failed_tally_timeout");
    assert_eq!(state_in(&path, &finished), "finished");
    let conn = rusqlite::Connection::open(&path).unwrap();
    assert_eq!(cts_of(&conn, &failed) + cts_of(&conn, &finished), 0);
}

/// Held packages load in the order asked, cut by bytes (at least one), unknown ones skipped,
/// each with its key and signature and its proof left in the body at its address, so the
/// wardens can check it again at re-admission; one whose body is not its digest's is skipped.
#[test]
fn held_packages_load_whole_and_cut_by_bytes() {
    use hub_store::QuarantineIn;
    let dir = tmpdir("held_load");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [9u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let env = |d: u8, v: u8| envelope(&[d; 32], &[v; 32], Some(b"proof".to_vec()));
    let real = |e: &BallotEnvelope| wardens_protocol::package::pkg_digest(&e.package);
    let (two, three) = (env(2, 1), env(3, 3));
    for (e, d, i) in [(&two, 2u8, 2u8), (&three, 3, 3)] {
        let q = QuarantineIn {
            digest: real(e),
            voter_id: [e.voter_pk[0]; 32],
            nonce: [d; 32],
            envelope: e,
            cts: &[vec![d; 1088], vec![d; 1088]],
        };
        hub_store::hold(&mut conn, &eid, &q, i, 1, 3, 2).unwrap();
    }
    let ask = [[9; 32], real(&two), real(&three)];
    let loaded = hub_store::load_held(&conn, &bs(&conn), &eid, &ask, 9, 2).unwrap();
    assert_eq!(
        loaded.len(),
        1,
        "cut by bytes, at least one, unknown skipped"
    );
    assert_eq!(loaded[0].digest, real(&two));
    assert_eq!(
        loaded[0].body_hash,
        wardens_protocol::body::body_hash(&wardens_protocol::body::body_bytes(&two).unwrap())
    );
    assert_eq!(
        loaded[0].envelope,
        BallotEnvelope {
            validity_proof: None,
            ..two.clone()
        }
    );
    let both = hub_store::load_held(&conn, &bs(&conn), &eid, &ask, usize::MAX, 2).unwrap();
    assert_eq!(both.len(), 2);
    // HUB-9: a held body that is not its row's package is not offered.
    let q = QuarantineIn {
        digest: [5; 32],
        voter_id: [5; 32],
        nonce: [5; 32],
        envelope: &env(5, 5),
        cts: &[vec![5; 1088], vec![5; 1088]],
    };
    hub_store::hold(&mut conn, &eid, &q, 4, 1, 3, 2).unwrap();
    let fake = hub_store::load_held(&conn, &bs(&conn), &eid, &[[5; 32]], usize::MAX, 2).unwrap();
    assert!(fake.is_empty());
}

/// A package's ciphertexts come back as exactly `1..=nu` in index order; a gap, which would shift
/// a ciphertext to another warden, is an error and the package is not offered.
#[test]
fn package_cts_refuse_a_gap_and_a_held_package_with_one_is_not_loaded() {
    let dir = tmpdir("cts_gap");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let eid = [30u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let one = hold_real_with_cts(&mut conn, &eid, 1, 1, 200);
    let two = hold_real_with_cts(&mut conn, &eid, 2, 2, 200);
    let want = vec![vec![1; 1088], vec![2; 1088]];
    assert_eq!(hub_store::package_cts(&conn, &eid, &one, 2).unwrap(), want);
    let both = hub_store::load_held(&conn, &bs(&conn), &eid, &[one, two], usize::MAX, 2).unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(both[0].cts, want);
    // Wrong expected count, a missing first row and a missing last row all fail.
    assert!(hub_store::package_cts(&conn, &eid, &one, 3).is_err());
    conn.execute(
        "DELETE FROM cts WHERE pkg_digest = ?1 AND idx = 1",
        [one.as_slice()],
    )
    .unwrap();
    assert!(matches!(
        hub_store::package_cts(&conn, &eid, &one, 2),
        Err(HubStoreError::Corrupt(_))
    ));
    conn.execute(
        "DELETE FROM cts WHERE pkg_digest = ?1 AND idx = 2",
        [two.as_slice()],
    )
    .unwrap();
    assert!(hub_store::package_cts(&conn, &eid, &two, 2).is_err());
    let none = hub_store::load_held(&conn, &bs(&conn), &eid, &[one, two], usize::MAX, 2).unwrap();
    assert!(none.is_empty(), "damaged packages are not offered");
}

/// The latest-`cast_at` lookup runs per package on the batch path: it must search by voter,
/// not walk `log_packages_by_cast_at` over the whole election.
#[test]
fn logged_latest_uses_the_voter_index() {
    let conn = wardens_hub::store::open(&tmpdir("plan-latest").join("hub.db")).unwrap();
    let plan: Vec<String> = conn
        .prepare(&format!(
            "EXPLAIN QUERY PLAN {}",
            wardens_hub::store::LOGGED_LATEST_SQL
        ))
        .unwrap()
        .query_map(
            rusqlite::params![[7u8; 32].as_slice(), [1u8; 32].as_slice()],
            |r| r.get(3),
        )
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(plan.iter().any(|p| p.contains("voter_id=?")), "{plan:?}");
    assert!(
        !plan.iter().any(|p| p.contains("log_packages_by_cast_at")),
        "{plan:?}"
    );
}

/// SPEC.md "Retention": a writer job's hold, which paces the vacuum, runs from the connection
/// taken to after the forced WAL checkpoint that follows the job, here slowed by a hook.
#[cfg(feature = "test-hooks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_writer_job_hold_counts_its_forced_checkpoint() {
    use std::sync::atomic::Ordering::Relaxed;
    use std::time::Duration;
    let path = tmpdir("store_write_held").join("hub.db");
    let mut conn = hub_store::open(&path).unwrap();
    let watch = Arc::new(hub_store::WalWatch::default());
    hub_store::install_wal_hook(&mut conn, watch.clone()).unwrap();
    // As if the WAL had passed the writer's bound.
    let page = watch.page.load(Relaxed);
    watch
        .frames
        .store(hub_store::WAL_POLICY.forced / page + 1, Relaxed);
    let db = hub_store::Db::new(conn, Default::default())
        .with_wal(watch.clone())
        .with_checkpoint_delay(Duration::from_millis(300));
    let ((), held) = db.write_held(|_| Ok(())).await.unwrap();
    assert_eq!(watch.forced.load(Relaxed), 1, "no forced checkpoint ran");
    assert!(held >= Duration::from_millis(300), "{held:?}");
}

/// Schema 23 (SPEC.md "Hub body store"): each body is stored at its address, `H("body", bytes)`,
/// once per election; none is inserted without one, and its address is never rewritten. A body
/// row that goes lists its address for the writer to unlink.
#[test]
fn schema_23_bodies_have_a_unique_body_hash() {
    let dir = tmpdir("schema_23_body_hash");
    let mut conn = hub_store::open(&dir.join("hub.db")).unwrap();
    let (eid, other) = ([5u8; 32], [6u8; 32]);
    ready_election(&conn, eid, [1; 32]);
    ready_election(&conn, other, [1; 32]);
    let env = envelope(&[1; 32], &[2; 32], Some(vec![9; 40]));
    let id = hub_store::insert_body(&conn, &eid, &env).unwrap();
    let bytes = wardens_protocol::body::body_bytes(&env).unwrap();
    let hash = wardens_protocol::body::body_hash(&bytes);
    let stored: (Vec<u8>, i64, i64, i64) = conn
        .query_row(
            "SELECT body_hash, len, env_len, proof_purged FROM ballot_bodies WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        stored,
        (
            hash.to_vec(),
            bytes.len() as i64,
            bytes.len() as i64 - 40,
            0
        )
    );
    assert_eq!(
        hub_store::body_len(&conn, &eid, &hash).unwrap(),
        Some(bytes.len() as u64)
    );
    assert_eq!(hub_store::body_len(&conn, &other, &hash).unwrap(), None);
    // One body per address and election; another election may hold the same bytes.
    let again = hub_store::insert_body(&conn, &eid, &env).expect_err("same address");
    assert!(again.to_string().contains("UNIQUE"), "{again}");
    hub_store::insert_body(&conn, &other, &env).unwrap();
    // No body without its address, and none rewritten.
    let unaddressed = conn.execute(
        "INSERT INTO ballot_bodies (election_id, len, env_len) VALUES (?1, 5, 5)",
        [eid.as_slice()],
    );
    assert!(unaddressed.is_err(), "a body without its address");
    let rewrite = conn.execute(
        "UPDATE ballot_bodies SET body_hash = ?2 WHERE id = ?1",
        params![id, [0u8; 32].as_slice()],
    );
    assert!(rewrite.is_err(), "an address rewritten");
    // The store reads it back by address; a deleted body lists its address once.
    let read = wardens_hub::bodies::BodyStore::read(&bs(&conn), &eid, &hash).unwrap();
    assert_eq!(read, wardens_hub::bodies::BodyRead::Present(bytes));
    conn.execute("DELETE FROM ballot_bodies WHERE id = ?1", [id])
        .unwrap();
    let listed: Vec<(Vec<u8>, Vec<u8>)> = conn
        .prepare("SELECT election_id, body_hash FROM body_unlinks")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(listed, [(eid.to_vec(), hash.to_vec())]);
    // The writer unlinks the file after the commit.
    let files = bs(&conn);
    assert_eq!(hub_store::drain_unlinks(&mut conn, &files).unwrap(), 1);
    assert_eq!(
        wardens_hub::bodies::BodyStore::read(&files, &eid, &hash).unwrap(),
        wardens_hub::bodies::BodyRead::Missing
    );
}

/// A fixture policy (ν = 3) whose signed `ballot_rules` name proof suite `suite`.
fn policy_under(suite: [u8; 2]) -> wardens_ballot::params::StarkElectionParams {
    use wardens_ballot::params::{StarkElectionParams, rules_digest_for};
    let mode = wardens_ballot::mode::BallotMode {
        num_fields: 2,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 1,
        max_value_sum: 6,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: false,
    };
    let f = wardens_ballot::testing::fixture(3, 2, mode, 100, 4, 5);
    let p = &f.policy;
    let mut w = p.wardens.clone();
    w.ballot_rules = rules_digest_for(suite, &p.mode, p.max_weight, p.packing());
    StarkElectionParams::new(w, p.mode, p.max_weight).unwrap()
}

/// SPEC.md §13.2: a live election of each legacy proof suite stops the start and
/// `--check-upgrade`, naming it, its suite and the count, the file unchanged; once it is
/// terminal, or for a current-suite election, the hub opens.
#[test]
fn a_live_legacy_suite_election_refuses_the_start() {
    use wardens_ballot::params::{LEGACY_PROOF_SUITES, PROOF_SUITE};
    let caps = hub_store::LiveCaps {
        per_organizer: 8,
        total: 8,
    };
    let suites = (LEGACY_PROOF_SUITES.into_iter()).map(|s| (s, true));
    for (suite, refused) in [(PROOF_SUITE, false)].into_iter().chain(suites) {
        let name = format!("{:02x}{:02x}", suite[0], suite[1]);
        let dir = tmpdir(&format!("legacy_suite_{name}"));
        let path = dir.join("hub.db");
        let p = policy_under(suite);
        let mut conn = hub_store::open(&path).unwrap();
        hub_store::insert_election(&mut conn, &p.wardens, b"sig", &[], &p.encode(), 0, caps)
            .unwrap();
        drop(conn);
        let check = hub_store::check_upgrade(&path).unwrap();
        assert_eq!(check.refused(), refused, "{check}");
        match hub_store::open(&path) {
            Err(HubStoreError::Schema(m)) if refused => {
                let id = wardens_protocol::wire::hex32(&p.wardens.election_id);
                let named = format!("suite {name} (1 such)");
                assert!(m.contains(&id) && m.contains(&named), "{m}");
                assert!(check.to_string().contains("REFUSED"), "{check}");
            }
            Ok(_) if !refused => {}
            other => panic!("{suite:02x?}: {:?}", other.map(|_| ())),
        }
        if refused {
            let c = rusqlite::Connection::open(&path).unwrap();
            c.execute(
                "UPDATE elections SET state = ?1",
                params![ElectionState::Finished.as_db_str()],
            )
            .unwrap();
            drop(c);
            assert!(!hub_store::check_upgrade(&path).unwrap().refused());
            hub_store::open(&path).unwrap();
        }
    }
}

/// Refusal order: a schema 22 file is refused for any live election before the suite is read,
/// so a live legacy-suite one is named "not finished"; once it is terminal the file moves on
/// and the suite check passes it.
#[test]
fn a_live_legacy_suite_election_at_schema_22_is_refused_as_unfinished() {
    use wardens_ballot::params::LEGACY_PROOF_SUITES;
    let caps = hub_store::LiveCaps {
        per_organizer: 8,
        total: 8,
    };
    let path = tmpdir("legacy_suite_v22").join("hub.db");
    let p = policy_under(LEGACY_PROOF_SUITES[1]);
    let mut conn = hub_store::open(&path).unwrap();
    hub_store::insert_election(&mut conn, &p.wardens, b"sig", &[], &p.encode(), 0, caps).unwrap();
    drop(conn);
    common::back_to_22(&path);
    let before = std::fs::read(&path).unwrap();
    let check = hub_store::check_upgrade(&path).unwrap();
    assert_eq!(check.version, 22);
    let why = check.refusal.clone().expect("refused");
    assert!(
        why.contains("not finished") && !why.contains("suite"),
        "{why}"
    );
    match hub_store::open(&path) {
        Err(HubStoreError::Schema(m)) => {
            assert!(
                m.contains("schema 22 to 24 refused") && m.contains("not finished"),
                "{m}"
            )
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the refused file is unchanged"
    );
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute(
        "UPDATE elections SET state = ?1",
        params![ElectionState::Finished.as_db_str()],
    )
    .unwrap();
    drop(c);
    assert!(!hub_store::check_upgrade(&path).unwrap().refused());
    drop(hub_store::open(&path).unwrap());
    let after = hub_store::check_upgrade(&path).unwrap();
    assert_eq!((after.version, after.refusal), (24, None));
}

/// ARCH-1: an audit answer and the state that decides its caching come from one snapshot, so
/// a close committed while the answer is read cannot mark a log still growing as final.
#[test]
fn an_audit_read_and_its_state_share_one_snapshot() {
    let path = tmpdir("audit_snapshot").join("hub.db");
    let conn = hub_store::open(&path).unwrap();
    let eid = [31u8; 32];
    ready_election(&conn, eid, [4; 32]);
    let reader = hub_store::open_reader(&path).unwrap();
    let state = |c: &rusqlite::Connection| -> Result<String, hub_store::HubStoreError> {
        let sql = "SELECT state FROM elections WHERE election_id = ?1";
        Ok(c.query_row(sql, [eid.as_slice()], |r| r.get(0))?)
    };
    let read = hub_store::with_state(&reader, &eid, |tx| {
        conn.execute(
            "UPDATE elections SET state = 'finished' WHERE election_id = ?1",
            [eid.as_slice()],
        )
        .unwrap();
        state(tx)
    });
    assert_eq!(read.unwrap(), Some(("ready".to_string(), false)));
    let again = hub_store::with_state(&reader, &eid, state).unwrap();
    assert_eq!(again, Some(("finished".to_string(), true)));
    assert_eq!(
        hub_store::with_state(&reader, &[1; 32], state).unwrap(),
        None
    );
}
