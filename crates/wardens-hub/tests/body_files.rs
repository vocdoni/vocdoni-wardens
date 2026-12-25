//! Hub ballot body files (SPEC.md "Ingest queue", Storage): a body is written to `tmp/` by the
//! request, hard-linked to its address and fsynced before the writer has its row, and unlinked by
//! its temporary name after the commit; a row that is not inserted, or a rolled-back group, leaves no file at an address; an
//! unlink skips an address that has a row again; the start-up sweeps what a crash left and
//! refuses a queued row whose file is short; `--check-bodies` hashes the files.
mod common;

use common::body_files::*;
use common::*;
use rusqlite::Connection;
use wardens_hub::bodies::{BodyRead, BodyStore, FileBodies, LinkedGroup};
use wardens_hub::store as hub_store;
use wardens_protocol::wire::{AdmissionError, PackageStatus, SubmitOutcome as O};

const EID: [u8; 32] = [0x51; 32];

/// HUB-2: a request's bodies are staged on several threads, each file still under its own row:
/// bodies of distinct sizes come back in row order. Staging that fails leaves no temporary file.
#[test]
fn staged_bodies_keep_their_row_order() {
    use std::os::unix::fs::PermissionsExt;
    let (_, conn) = store_with("stage_order", &[EID]);
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let rows: Vec<_> = (1..=40u8)
        .map(|d| {
            let mut r = row(d, d);
            r.envelope.package.extend(vec![d; usize::from(d) * 37]);
            r.digest = wardens_protocol::package::pkg_digest(&r.envelope.package);
            r
        })
        .collect();
    let staged = hub_store::stage_job(&files, &job(EID, rows.clone())).unwrap();
    assert_eq!(staged.0.len(), rows.len());
    for (s, r) in staged.0.iter().zip(&rows) {
        let bytes = wardens_protocol::body::body_bytes(&r.envelope).unwrap();
        assert_eq!((s.hash, s.len), (address(&r.envelope), bytes.len() as u64));
        assert_eq!(std::fs::read(&s.tmp).unwrap(), bytes);
    }
    drop(staged);
    assert!(files.tmp_files().unwrap().is_empty());
    let tmp = (files
        .address(&EID, &[0; 32])
        .parent()
        .unwrap()
        .parent()
        .unwrap())
    .join("tmp");
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o500)).unwrap();
    let failed = hub_store::stage_job(&files, &job(EID, rows));
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(failed.is_err());
    assert!(files.tmp_files().unwrap().is_empty());
}

/// AC14: two submissions of the same bytes, in one group and in the next, are `AlreadyQueued`;
/// each one's temporary file is unlinked by its own name and the first row's file stays.
#[test]
fn same_bytes_twice_already_queued_keeps_the_first_rows_file() {
    let (path, mut conn) = store_with("same_bytes", &[EID]);
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let r = row(1, 1);
    let jobs = [job(EID, vec![r.clone()]), job(EID, vec![r.clone()])];
    let staged = jobs
        .iter()
        .map(|j| hub_store::stage_job(&files, j).unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        files.tmp_files().unwrap().len(),
        2,
        "one temporary file each"
    );
    let out = hub_store::enqueue_group(&mut conn, &files, &jobs, staged, NOW, ROOMY);
    let outs: Vec<_> = out.into_iter().map(Result::unwrap).collect();
    assert_eq!(
        outs,
        [
            hub_store::Enqueued::Done(vec![O::Queued { seq: 0 }]),
            hub_store::Enqueued::Done(vec![O::AlreadyQueued { seq: 0 }])
        ]
    );
    let hash = address(&r.envelope);
    let body = wardens_protocol::body::body_bytes(&r.envelope).unwrap();
    assert_eq!(read(&files, &EID, &hash), BodyRead::Present(body.clone()));
    assert!(files.tmp_files().unwrap().is_empty());
    // The same bytes in the next group.
    let one = [job(EID, vec![r.clone()])];
    let staged = vec![hub_store::stage_job(&files, &one[0]).unwrap()];
    let out = hub_store::enqueue_group(&mut conn, &files, &one, staged, NOW, ROOMY);
    assert_eq!(
        out.into_iter().map(Result::unwrap).collect::<Vec<_>>(),
        [hub_store::Enqueued::Done(vec![O::AlreadyQueued { seq: 0 }])]
    );
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    assert_eq!(read(&files, &EID, &hash), BodyRead::Present(body));
    assert!(files.tmp_files().unwrap().is_empty());
    assert!(
        wardens_hub::bodies::BodyStore::unlogged(&files, &EID, &hash),
        "queued: unlogged"
    );
    drop(conn);
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// A group whose second job fails after its first row's file was linked: the group rolls back
/// and each job is tried alone; the failed job's linked address is unlinked (no row holds it),
/// the other job's file stays, and no temporary file is left.
#[test]
fn a_failed_group_commit_leaves_no_file_at_an_address() {
    let (_, mut conn) = store_with("failed_group", &[EID]);
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let (a, b1, b2) = (row(1, 1), row(2, 2), row(3, 3));
    // The queue row of b2 cannot be written: its job fails after b1 is linked.
    conn.execute_batch(&format!(
        "CREATE TRIGGER fail_b2 BEFORE INSERT ON ingest_queue
         WHEN NEW.pkg_digest = x'{}'
         BEGIN SELECT RAISE(ABORT, 'test: b2 fails'); END;",
        wardens_protocol::wire::hex32(&b2.digest)
    ))
    .unwrap();
    let jobs = [
        job(EID, vec![a.clone()]),
        job(EID, vec![b1.clone(), b2.clone()]),
    ];
    let staged = jobs
        .iter()
        .map(|j| hub_store::stage_job(&files, j).unwrap())
        .collect::<Vec<_>>();
    let out = hub_store::enqueue_group(&mut conn, &files, &jobs, staged, NOW, ROOMY);
    assert_eq!(
        out[0].as_ref().unwrap(),
        &hub_store::Enqueued::Done(vec![O::Queued { seq: 0 }])
    );
    assert!(out[1].is_err());
    assert_eq!(on_disk(&files, &EID, &address(&a.envelope)), (true, false));
    for r in [&b1, &b2] {
        assert_eq!(on_disk(&files, &EID, &address(&r.envelope)), (false, false));
        assert!(!wardens_hub::bodies::BodyStore::unlogged(
            &files,
            &EID,
            &address(&r.envelope)
        ));
    }
    assert!(files.tmp_files().unwrap().is_empty());
}

/// `jobs` staged and linked as the enqueue task does it, before the writer has them.
fn linked(files: &FileBodies, jobs: &[hub_store::EnqueueJob]) -> LinkedGroup {
    let staged = jobs.iter().map(|j| hub_store::stage_job(files, j).unwrap());
    files.link_group(staged.collect())
}

fn stored(
    conn: &mut Connection,
    files: &FileBodies,
    jobs: &[hub_store::EnqueueJob],
    mut group: LinkedGroup,
) -> Vec<hub_store::Enqueued> {
    let out = hub_store::enqueue_linked(conn, files, jobs, &mut group, NOW, ROOMY);
    group.finish(files);
    out.into_iter().map(Result::unwrap).collect()
}

fn mode(dir: &std::path::Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// SPEC.md "Ingest queue", Storage: a group's bodies are at their addresses, unlogged, before the
/// writer has the group, which then links none: it could not, their temporary files gone.
#[test]
fn the_writer_links_no_body_the_enqueue_task_linked() {
    let (path, mut conn) = store_with("linked_before", &[EID]);
    let files = FileBodies::of(&conn);
    let r = row(1, 1);
    let hash = address(&r.envelope);
    let jobs = [job(EID, vec![r])];
    let group = linked(&files, &jobs);
    assert!(group.durable());
    assert_eq!(on_disk(&files, &EID, &hash), (true, false));
    assert!(files.unlogged(&EID, &hash), "no row yet: not logged");
    std::fs::remove_file(&group.jobs[0].0[0].tmp).unwrap();
    let out = stored(&mut conn, &files, &jobs, group);
    assert_eq!(out, [hub_store::Enqueued::Done(vec![O::Queued { seq: 0 }])]);
    assert!(files.unlogged(&EID, &hash), "queued");
    assert!(files.tmp_files().unwrap().is_empty());
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// An unlink listed for a deleted row of the same bytes and drained between the link and the
/// transaction takes the file away: the writer links it again before it commits the row.
#[test]
fn an_unlink_between_link_and_insert_loses_no_body() {
    let (path, mut conn) = store_with("unlink_between", &[EID]);
    let files = FileBodies::of(&conn);
    let r = row(1, 1);
    let hash = address(&r.envelope);
    let jobs = [job(EID, vec![r])];
    let group = linked(&files, &jobs);
    stored(&mut conn, &files, &jobs, group);
    hub_store::refuse(&mut conn, &EID, &[0], AdmissionError::CustodyRefused, NOW).unwrap();
    let group = linked(&files, &jobs);
    assert_eq!(hub_store::drain_unlinks(&mut conn, &files).unwrap(), 1);
    assert_eq!(on_disk(&files, &EID, &hash), (false, false));
    let out = stored(&mut conn, &files, &jobs, group);
    assert_eq!(out, [hub_store::Enqueued::Done(vec![O::Queued { seq: 1 }])]);
    assert!(files.unlogged(&EID, &hash));
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// A linked body whose row is not inserted leaves its address: one of a closed election, one
/// whose job fails, and one of a logged package whose proof was purged (its envelope stays). A
/// body that is queued already keeps its file.
#[test]
fn a_linked_body_without_its_row_leaves_no_file() {
    const CLOSED: [u8; 32] = [0x52; 32];
    let (path, mut conn) = store_with("linked_refused", &[EID, CLOSED]);
    let files = FileBodies::of(&conn);
    let (queued, logged, new, fails) = (row(1, 1), row(2, 2), row(3, 3), row(4, 4));
    let first = [
        job(EID, vec![queued.clone()]),
        job(CLOSED, vec![logged.clone()]),
    ];
    let group = linked(&files, &first);
    stored(&mut conn, &files, &first, group);
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: CLOSED,
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        acks: vec![],
    };
    let inf = inflight(&logged);
    hub_store::commit_batch(&mut conn, &CLOSED, &inf, &cert, &[2; 32], NOW, 10, &[]).unwrap();
    conn.execute(
        "UPDATE elections SET state = 'failed_tally_timeout' WHERE election_id = ?1",
        [CLOSED.as_slice()],
    )
    .unwrap();
    while !hub_store::purge_step_with(&mut conn, &files, &CLOSED, NOW).unwrap() {}
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    conn.execute_batch(&format!(
        "CREATE TRIGGER fails BEFORE INSERT ON ingest_queue WHEN NEW.pkg_digest = x'{}'
         BEGIN SELECT RAISE(ABORT, 'test'); END;",
        wardens_protocol::wire::hex32(&fails.digest)
    ))
    .unwrap();
    let jobs = [
        job(EID, vec![queued.clone()]),
        job(CLOSED, vec![logged.clone()]),
        job(CLOSED, vec![new.clone()]),
        job(EID, vec![fails.clone()]),
    ];
    let mut group = linked(&files, &jobs);
    assert_eq!(files.tmp_files().unwrap().len(), 4);
    let out = hub_store::enqueue_linked(&mut conn, &files, &jobs, &mut group, NOW, ROOMY);
    group.finish(&files);
    assert!(
        out[3].is_err() && out[..3].iter().all(Result::is_ok),
        "{out:?}"
    );
    let at = |eid: &[u8; 32], r: &hub_store::QueueIn| {
        let hash = address(&r.envelope);
        (on_disk(&files, eid, &hash), files.unlogged(eid, &hash))
    };
    assert_eq!(at(&EID, &queued), ((true, false), true));
    assert_eq!(at(&CLOSED, &logged), ((false, true), false));
    assert_eq!(at(&CLOSED, &new), ((false, false), false));
    assert_eq!(at(&EID, &fails), ((false, false), false));
    assert!(files.tmp_files().unwrap().is_empty());
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// A group linked and never handed to the writer (the hub stopped or died) keeps its temporary
/// files, by which the next start finds and clears its addresses.
#[test]
fn a_group_the_writer_never_took_is_cleared_at_the_next_start() {
    let (path, mut conn) = store_with("linked_dropped", &[EID]);
    let files = FileBodies::of(&conn);
    let r = row(1, 1);
    let hash = address(&r.envelope);
    drop(linked(&files, &[job(EID, vec![r])]));
    assert_eq!(on_disk(&files, &EID, &hash), (true, false));
    assert_eq!(files.tmp_files().unwrap().len(), 1);
    let next = FileBodies::of(&conn);
    wardens_hub::bodies::startup_sweep(&mut conn, &next).unwrap();
    assert_eq!(on_disk(&files, &EID, &hash), (false, false));
    assert!(files.tmp_files().unwrap().is_empty());
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// A crash with the body of a logged, purged package linked again: the next start removes the file
/// and keeps the envelope, as the group's end would; the live check of the group skips it.
#[test]
fn the_start_clears_a_linked_body_whose_proof_was_purged() {
    let (path, mut conn) = store_with("linked_purged", &[EID]);
    let files = FileBodies::of(&conn);
    let r = row(1, 1);
    let hash = address(&r.envelope);
    let jobs = [job(EID, vec![r.clone()])];
    let group = linked(&files, &jobs);
    stored(&mut conn, &files, &jobs, group);
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: EID,
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        acks: vec![],
    };
    let inf = inflight(&r);
    hub_store::commit_batch(&mut conn, &EID, &inf, &cert, &[2; 32], NOW, 10, &[]).unwrap();
    conn.execute("UPDATE elections SET state = 'failed_tally_timeout'", [])
        .unwrap();
    while !hub_store::purge_step_with(&mut conn, &files, &EID, NOW).unwrap() {}
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    let group = linked(&files, &jobs);
    assert_eq!(on_disk(&files, &EID, &hash), (true, true));
    let live = hub_store::check_files(&conn, &files, None, true, &|| false).unwrap();
    assert_eq!(live, Vec::<String>::new());
    drop(group);
    let next = FileBodies::of(&conn);
    wardens_hub::bodies::startup_sweep(&mut conn, &next).unwrap();
    assert_eq!(on_disk(&next, &EID, &hash), (false, true));
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// An address that cannot be cleared stops neither the others nor the end of the group: its file
/// is no longer unlogged, the live check reports it, and the next start removes it.
#[test]
fn an_address_that_does_not_clear_leaves_the_group() {
    const CLOSED: [u8; 32] = [0x5C; 32];
    let (path, mut conn) = store_with("clear_fails", &[EID]);
    let files = FileBodies::of(&conn);
    let rows: Vec<_> = (1..=8).map(|d| row(d, d)).collect();
    let bad = files.address(&CLOSED, &address(&rows[0].envelope));
    let jobs = [job(CLOSED, rows.clone())];
    let mut group = linked(&files, &jobs);
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(600);
    let f = std::fs::File::options().write(true).open(&bad).unwrap();
    f.set_modified(old).unwrap();
    let aa = bad.parent().unwrap();
    mode(aa, 0o500);
    hub_store::enqueue_linked(&mut conn, &files, &jobs, &mut group, NOW, ROOMY);
    mode(aa, 0o700);
    group.finish(&files);
    for r in &rows {
        let hash = address(&r.envelope);
        let same_dir = files.address(&CLOSED, &hash).parent() == Some(aa);
        assert_eq!(on_disk(&files, &CLOSED, &hash).0, same_dir);
        assert!(!files.unlogged(&CLOSED, &hash));
    }
    let live = hub_store::check_files(&conn, &files, None, true, &|| false).unwrap();
    assert!(live.iter().any(|p| p.contains("no body row")), "{live:?}");
    let next = FileBodies::of(&conn);
    wardens_hub::bodies::startup_sweep(&mut conn, &next).unwrap();
    assert!(!bad.exists() && next.tmp_files().unwrap().is_empty());
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// Bodies that cannot be linked before the writer fail no other request: the writer links what it
/// can, and only the job of the bad directory fails.
#[test]
fn a_group_that_does_not_link_falls_back_to_the_writer() {
    let (path, mut conn) = store_with("link_fails", &[EID]);
    let files = FileBodies::of(&conn);
    let (good, bad) = (row(1, 1), row(2, 2));
    let jobs = [job(EID, vec![good.clone()]), job(EID, vec![bad.clone()])];
    let staged = jobs
        .iter()
        .map(|j| hub_store::stage_job(&files, j).unwrap());
    let staged = staged.collect();
    let aa = files.address(&EID, &address(&bad.envelope));
    let aa = aa.parent().unwrap();
    mode(aa, 0o500);
    let mut group = files.link_group(staged);
    assert!(!group.durable());
    let out = hub_store::enqueue_linked(&mut conn, &files, &jobs, &mut group, NOW, ROOMY);
    group.finish(&files);
    mode(aa, 0o700);
    assert!(out[0].is_ok() && out[1].is_err(), "{out:?}");
    assert_eq!(
        on_disk(&files, &EID, &address(&good.envelope)),
        (true, false)
    );
    assert!(files.tmp_files().unwrap().is_empty());
    assert_eq!(file_problems(&path), Vec::<String>::new());
}

/// The same bytes sent again replace the file of a live row at once: a reader never finds the
/// address empty.
#[test]
fn a_body_linked_again_is_never_missing() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let (_, mut conn) = store_with("link_again", &[EID]);
    let files = FileBodies::of(&conn);
    let r = row(1, 1);
    let hash = address(&r.envelope);
    let jobs = [job(EID, vec![r])];
    let group = linked(&files, &jobs);
    stored(&mut conn, &files, &jobs, group);
    let (stop, reads) = (AtomicBool::new(false), std::sync::atomic::AtomicU64::new(0));
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(SeqCst) {
                let got = files.read(&EID, &hash).unwrap();
                if !matches!(got, BodyRead::Present(_)) {
                    stop.store(true, SeqCst);
                    panic!("the address of a live row was empty: {got:?}");
                }
                reads.fetch_add(1, SeqCst);
            }
        });
        for _ in 0..3_000 {
            if stop.load(SeqCst) {
                break;
            }
            let group = linked(&files, &jobs);
            stored(&mut conn, &files, &jobs, group);
        }
        stop.store(true, SeqCst);
    });
    assert!(reads.into_inner() > 1_000);
}

/// The background check of a running hub reports no file of the group in progress, however long
/// the group waits for the writer.
#[test]
fn a_live_check_skips_a_group_waiting_for_the_writer() {
    let (path, conn) = store_with("linked_check", &[EID]);
    let files = FileBodies::of(&conn);
    let r = row(1, 1);
    let at = files.address(&EID, &address(&r.envelope));
    let group = linked(&files, &[job(EID, vec![r])]);
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(600);
    let f = std::fs::File::options().write(true).open(at).unwrap();
    f.set_modified(old).unwrap();
    let reader = hub_store::open_reader(&path).unwrap();
    let check = |f| hub_store::check_files(&reader, f, None, true, &|| false).unwrap();
    assert_eq!(check(&files), Vec::<String>::new());
    assert_eq!(check(&FileBodies::of(&conn)).len(), 1, "without the group");
    drop(group);
}

/// A body deleted and queued again before the writer drains its unlink keeps its file: the
/// drain sees a row at the address and only deletes the entry.
#[test]
fn an_unlink_skips_an_address_that_has_a_row_again() {
    let (_, mut conn) = store_with("unlink_again", &[EID]);
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let r = row(1, 1);
    let hash = address(&r.envelope);
    let enqueue = |c: &mut Connection| {
        hub_store::enqueue(c, &[job(EID, vec![r.clone()])], NOW, ROOMY).unwrap()
    };
    enqueue(&mut conn);
    hub_store::refuse(&mut conn, &EID, &[0], AdmissionError::CustodyRefused, NOW).unwrap();
    let listed = |c: &Connection| -> i64 {
        c.query_row("SELECT count(*) FROM body_unlinks", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(listed(&conn), 1);
    // Queued again: a new row at the same address, its file linked over the old one.
    assert_eq!(
        enqueue(&mut conn),
        [hub_store::Enqueued::Done(vec![O::Queued { seq: 1 }])]
    );
    assert_eq!(hub_store::drain_unlinks(&mut conn, &files).unwrap(), 1);
    assert_eq!(listed(&conn), 0);
    assert!(matches!(read(&files, &EID, &hash), BodyRead::Present(_)));
    // Deleted for good: the next drain unlinks it.
    hub_store::refuse(&mut conn, &EID, &[1], AdmissionError::CustodyRefused, NOW).unwrap();
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    assert_eq!(read(&files, &EID, &hash), BodyRead::Missing);
}

/// `--check-bodies` hashes every unpurged file against its address and length, sizes every
/// envelope file against `env_len`, and lists files with no row and rows with no file.
#[test]
fn check_bodies_hashes_unpurged_files_and_sizes_env_files() {
    const FAILED: [u8; 32] = [0x52; 32];
    let (path, mut conn) = store_with("check_files", &[EID, FAILED]);
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let rows: Vec<_> = (1..=3).map(|d| row(d, d)).collect();
    hub_store::enqueue(&mut conn, &[job(EID, rows.clone())], NOW, ROOMY).unwrap();
    // A logged body of a failed election, its proof purged.
    let p = row(9, 9);
    hub_store::enqueue(&mut conn, &[job(FAILED, vec![p.clone()])], NOW, ROOMY).unwrap();
    let inflight = inflight(&p);
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: FAILED,
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        acks: vec![],
    };
    hub_store::commit_batch(&mut conn, &FAILED, &inflight, &cert, &[2; 32], NOW, 10, &[]).unwrap();
    conn.execute(
        "UPDATE elections SET state = 'failed_tally_timeout' WHERE election_id = ?1",
        [FAILED.as_slice()],
    )
    .unwrap();
    while !hub_store::purge_step_with(&mut conn, &files, &FAILED, NOW).unwrap() {}
    hub_store::drain_unlinks(&mut conn, &files).unwrap();
    assert_eq!(
        on_disk(&files, &FAILED, &address(&p.envelope)),
        (false, true)
    );
    drop(conn);
    assert_eq!(
        hub_store::check_bodies(&path, None).unwrap(),
        Vec::<String>::new()
    );
    // One byte flipped (same length), one file cut short, one gone, a stray file, a short
    // envelope file.
    let addr = |r: &hub_store::QueueIn| files.address(&EID, &address(&r.envelope));
    let mut b = std::fs::read(addr(&rows[0])).unwrap();
    let last = b.len() - 1;
    b[last] ^= 1;
    std::fs::write(addr(&rows[0]), b).unwrap();
    let b = std::fs::read(addr(&rows[1])).unwrap();
    std::fs::write(addr(&rows[1]), &b[..b.len() - 1]).unwrap();
    std::fs::remove_file(addr(&rows[2])).unwrap();
    std::fs::write(addr(&rows[2]).with_file_name("stray"), b"x").unwrap();
    let env = files.env_path(&FAILED, &address(&p.envelope));
    let e = std::fs::read(&env).unwrap();
    std::fs::write(&env, &e[..e.len() - 1]).unwrap();
    let found = hub_store::check_bodies(&path, None).unwrap();
    let has = |s: &str| found.iter().filter(|f| f.contains(s)).count();
    assert_eq!(has("file does not hash to its address"), 2, "{found:?}");
    assert_eq!(has("not a body file"), 1, "{found:?}");
    assert_eq!(has(": no file"), 1, "{found:?}");
    assert_eq!(has("envelope file of"), 1, "{found:?}");
    // One election: its short envelope file, which no longer holds the logged package.
    let only = hub_store::check_bodies(&path, Some(&FAILED)).unwrap();
    assert_eq!(only.len(), 2, "{only:?}");
    assert!(only[0].starts_with("log_packages 0/0") && only[1].contains("envelope file of"));
}

/// AC16 support: a queued row whose file was cut short while the hub was down is refused
/// `CustodyRefused` by the start-up, before the hub serves, and counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_refuses_a_queued_row_with_a_short_file() {
    let mut c = Cluster::start("startup_short", 3, |_| {}).await;
    let mut org = Org::new(501, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
    }
    let (good, bad) = (org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[0]));
    let out = c
        .http
        .submit(&org.batch(vec![good.clone(), bad.clone()]))
        .await;
    assert!(out.iter().all(|o| matches!(o, O::Queued { .. })), "{out:?}");
    if let Some(h) = c.hub.take() {
        h.kill().await;
    }
    let files = dir_files(&c.dir);
    let short = files.address(&org.eid(), &address(&org.public(&bad)));
    let bytes = std::fs::read(&short).unwrap();
    std::fs::write(&short, &bytes[..bytes.len() / 2]).unwrap();
    let before = hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed);
    // Restarted with no warden connected, so no batch can form: only the start-up refuses.
    let hub = start_hub(hub_config(&c.dir, 3)).await;
    c.http = Http::new(hub.addr);
    c.hub = Some(hub);
    assert!(hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed) > before);
    assert!(matches!(
        c.http.status(&org.eid(), &org.digest(&bad)).await,
        PackageStatus::Refused {
            error: AdmissionError::CustodyRefused,
            ..
        }
    ));
    assert!(matches!(
        c.http.status(&org.eid(), &org.digest(&good)).await,
        PackageStatus::Queued { .. }
    ));
    let addr = c.addr();
    for w in &mut c.wardens {
        w.reconnect(addr).await;
    }
    let s = c
        .http
        .settle(
            &org.eid(),
            &[org.digest(&good)],
            sc(std::time::Duration::from_secs(60)),
        )
        .await;
    assert!(matches!(s[0], PackageStatus::Logged { .. }), "{s:?}");
    // The refused row's file is unlinked with its row.
    assert!(!short.exists());
    c.kill().await;
}

#[cfg(feature = "test-hooks")]
mod crash {
    use std::time::Duration;

    use wardens_hub::hooks::HubCrashPoint;

    use super::*;

    const T: Duration = Duration::from_secs(30);

    /// A hub killed at `point` storing one ballot: what the crash left (`tmp`, `addressed`);
    /// after the restart no temporary file, orphan or missing file, and the ballot logged
    /// (resubmitted if the crash came before the commit).
    async fn killed_at(name: &str, seed: u64, point: HubCrashPoint) -> (bool, bool, PackageStatus) {
        let mut c = Cluster::start(name, 3, |cfg| cfg.hooks.crash_at = Some(point)).await;
        let mut org = Org::new(seed, &ElectionSpec::new(3, 2, 2, 1, 3));
        let vks = c.ready(&mut org).await;
        for w in &mut c.wardens {
            w.disconnect();
        }
        let e = org.ballot(&vks, 0, &[1]);
        post_and_forget(c.addr(), &org.batch(vec![e.clone()]));
        tokio::time::timeout(T, c.hub.as_ref().unwrap().crashed())
            .await
            .expect("the crash point fired");
        let files = dir_files(&c.dir);
        let hash = address(&org.public(&e));
        let tmp = !files.tmp_files().unwrap().is_empty();
        let addressed = files.address(&org.eid(), &hash).exists();
        c.restart(|_| {}).await;
        assert!(
            files.tmp_files().unwrap().is_empty(),
            "a temporary file left"
        );
        let status = c.http.status(&org.eid(), &org.digest(&e)).await;
        if matches!(status, PackageStatus::Unknown) {
            assert!(!files.address(&org.eid(), &hash).exists(), "an orphan file");
            let out = c.http.submit(&org.batch(vec![e.clone()])).await;
            assert!(matches!(out[0], O::Queued { .. }), "{out:?}");
        }
        let s = c
            .http
            .settle(&org.eid(), &[org.digest(&e)], sc(Duration::from_secs(60)))
            .await;
        assert!(matches!(s[0], PackageStatus::Logged { .. }), "{s:?}");
        assert!(matches!(
            read(&files, &org.eid(), &hash),
            BodyRead::Present(_)
        ));
        let db = c.dir.join("hub.db");
        c.kill().await;
        assert_eq!(file_problems(&db), Vec::<String>::new());
        (tmp, addressed, status)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn killed_between_tmp_write_and_rename_leaves_no_orphan_and_no_missing_body() {
        let (tmp, addressed, status) =
            killed_at("crash_tmp", 511, HubCrashPoint::AfterBodyTmp).await;
        assert_eq!((tmp, addressed), (true, false));
        assert_eq!(status, PackageStatus::Unknown);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn killed_after_rename_before_commit_leaves_no_orphan_and_no_missing_body() {
        let (tmp, addressed, status) =
            killed_at("crash_rename", 512, HubCrashPoint::AfterBodyRename).await;
        assert_eq!((tmp, addressed), (true, true), "the address with no row");
        assert_eq!(status, PackageStatus::Unknown);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn killed_after_commit_before_unlink_leaves_no_orphan_and_no_missing_body() {
        let (tmp, addressed, status) =
            killed_at("crash_commit", 513, HubCrashPoint::AfterBodyCommit).await;
        assert_eq!((tmp, addressed), (true, true));
        assert!(
            matches!(
                status,
                PackageStatus::Queued { .. } | PackageStatus::Logged { .. }
            ),
            "{status:?}"
        );
    }
}

/// P3: the unlogged set follows the writer: a body is in it once queued, leaves it with the
/// commit that logs it (noted by the writer connection's own trigger), and the start-up rebuilds
/// it from the queue and the quarantine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_unlogged_set_follows_the_writer() {
    use wardens_hub::bodies::{BodyStore, FileBodies};
    let (path, conn) = store_with("unlogged_set", &[EID]);
    let db = wardens_hub::store::Db::new(conn, Default::default());
    let files = std::sync::Arc::new(FileBodies::open(&path));
    db.attach_files(files.clone()).unwrap();
    let (a, b) = (row(1, 1), row(2, 2));
    let jobs = vec![job(EID, vec![a.clone(), b.clone()])];
    let f = files.clone();
    db.write(move |c| {
        let out = hub_store::enqueue_group(c, &f, &jobs, Vec::new(), NOW, ROOMY);
        out.into_iter().collect::<Result<Vec<_>, _>>()
    })
    .await
    .unwrap();
    let (ha, hb) = (address(&a.envelope), address(&b.envelope));
    assert!(files.unlogged(&EID, &ha) && files.unlogged(&EID, &hb));
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: EID,
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        acks: vec![],
    };
    let inf = inflight(&a);
    db.write(move |c| hub_store::commit_batch(c, &EID, &inf, &cert, &[2; 32], NOW, 10, &[]))
        .await
        .unwrap();
    assert!(!files.unlogged(&EID, &ha), "logged");
    assert!(files.unlogged(&EID, &hb), "still queued");
    let rebuilt = FileBodies::open(&path);
    db.write_now(|c| wardens_hub::bodies::startup_sweep(c, &rebuilt))
        .unwrap();
    assert!(!rebuilt.unlogged(&EID, &ha) && rebuilt.unlogged(&EID, &hb));
}

/// HUB-9, S3: a queued body that decodes but whose package is no longer its row's `pkg_digest`
/// (a commitment byte changed on disk) is refused `CustodyRefused` before it is offered; the
/// other ballot is logged and the election goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queued_body_that_is_not_its_package_is_refused() {
    let mut c = Cluster::start("package_digest", 3, |cfg| {
        cfg.ready_wait = std::time::Duration::from_millis(300);
    })
    .await;
    let mut org = Org::new(502, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    for w in &mut c.wardens {
        w.disconnect();
        w.set_behavior(|b| {
            b.fetch_bodies = false;
            b.check_announced = false;
        });
    }
    let (good, bad) = (org.ballot(&vks, 0, &[1]), org.ballot(&vks, 1, &[0]));
    let out = c
        .http
        .submit(&org.batch(vec![good.clone(), bad.clone()]))
        .await;
    assert!(out.iter().all(|o| matches!(o, O::Queued { .. })), "{out:?}");
    let files = dir_files(&c.dir);
    let hash = address(&org.public(&bad));
    for path in [
        files.address(&org.eid(), &hash),
        files.env_path(&org.eid(), &hash),
    ] {
        if let Ok(mut bytes) = std::fs::read(&path) {
            bytes[2_000] ^= 1;
            std::fs::write(&path, bytes).unwrap();
        }
    }
    let before = hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed);
    let addr = c.addr();
    for w in &mut c.wardens {
        w.reconnect(addr).await;
    }
    let ds = [org.digest(&good), org.digest(&bad)];
    let s = (c.http)
        .settle(&org.eid(), &ds, sc(std::time::Duration::from_secs(60)))
        .await;
    assert!(matches!(s[0], PackageStatus::Logged { .. }), "{s:?}");
    assert!(
        matches!(
            s[1],
            PackageStatus::Refused {
                error: AdmissionError::CustodyRefused,
                ..
            }
        ),
        "{s:?}"
    );
    assert!(hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed) > before);
    c.kill().await;
}

/// HUB-4: the background check goes election by election, live ones first, still checks the
/// files of a terminal election, and paces its reads at its rate.
#[test]
fn the_background_check_is_paced_per_election_and_keeps_terminal_archives() {
    const DONE: [u8; 32] = [0x53; 32];
    let (path, mut conn) = store_with("check_paced", &[DONE, EID]);
    conn.execute(
        "UPDATE elections SET created_at = 1 WHERE election_id = ?1",
        [EID.as_slice()],
    )
    .unwrap();
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let big = |d: u8| {
        let mut r = row(d, d);
        r.envelope.validity_proof = Some(vec![d; 256 << 10]);
        r
    };
    let (live, done) = (big(1), big(2));
    hub_store::enqueue(&mut conn, &[job(EID, vec![live.clone()])], NOW, ROOMY).unwrap();
    hub_store::enqueue(&mut conn, &[job(DONE, vec![done.clone()])], NOW, ROOMY).unwrap();
    // The finished election's body is logged: a terminal state drops queued ones.
    let cert = wardens_protocol::batch::CustodyCertificate {
        election_id: DONE,
        batch_no: 0,
        prev_head: [1; 32],
        d_b: [7; 32],
        k: 1,
        acks: vec![],
    };
    let inf = inflight(&done);
    hub_store::commit_batch(&mut conn, &DONE, &inf, &cert, &[2; 32], NOW, 10, &[]).unwrap();
    conn.execute(
        "UPDATE elections SET state = 'finished' WHERE election_id = ?1",
        [DONE.as_slice()],
    )
    .unwrap();
    for (eid, r) in [(EID, &live), (DONE, &done)] {
        let at = files.address(&eid, &address(&r.envelope));
        let mut b = std::fs::read(&at).unwrap();
        b[0] ^= 1;
        std::fs::write(&at, b).unwrap();
    }
    let reader = hub_store::open_reader(&path).unwrap();
    let bytes: u64 = [EID, DONE]
        .iter()
        .zip([&live, &done])
        .map(|(e, r)| {
            std::fs::metadata(files.address(e, &address(&r.envelope)))
                .unwrap()
                .len()
        })
        .sum();
    let rate = bytes * 4;
    let t = std::time::Instant::now();
    let found = hub_store::check_paced(&reader, &files, rate, &|| false).unwrap();
    assert!(
        t.elapsed() >= std::time::Duration::from_millis(240),
        "{:?}",
        t.elapsed()
    );
    let order: Vec<_> = found.iter().map(|(e, p)| (*e, p.len())).collect();
    assert_eq!(order, [(EID, 1), (DONE, 1)], "{found:?}");
    let unpaced = std::time::Instant::now();
    hub_store::check_paced(&reader, &files, 0, &|| false).unwrap();
    assert!(unpaced.elapsed() < std::time::Duration::from_millis(200));
}

/// HUB-4: the background check runs again every `body_check_period`, so a body damaged after
/// the start is found and counted without a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_background_check_repeats_on_its_period() {
    let c = Cluster::start("check_period", 3, |cfg| {
        cfg.body_check_period = std::time::Duration::from_millis(200);
    })
    .await;
    let mut org = Org::new(502, &ElectionSpec::new(3, 2, 2, 1, 3));
    let vks = c.ready(&mut org).await;
    let b = org.ballot(&vks, 0, &[1]);
    c.http
        .submit_logged(&org.params, &org.batch(vec![b.clone()]))
        .await;
    let at = dir_files(&c.dir).address(&org.eid(), &address(&org.public(&b)));
    let mut bytes = std::fs::read(&at).unwrap();
    bytes[0] ^= 1;
    std::fs::write(&at, bytes).unwrap();
    let before = hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed);
    let found = wait_for(sc(std::time::Duration::from_secs(10)), || async {
        (hub_store::BODY_CORRUPT.load(std::sync::atomic::Ordering::Relaxed) > before).then_some(())
    })
    .await;
    assert!(found.is_some(), "a later pass found the damaged body");
    c.kill().await;
}

/// The file store's ranged read seeks to the slice of a stored body, tells a range past its end
/// from a purged body (only its envelope file) and from a missing one.
#[test]
fn a_ranged_read_seeks_to_the_slice_of_the_file() {
    use wardens_hub::bodies::{BodyStore, ByteRange, RangeRead};
    let (_, mut conn) = store_with("range_read", &[EID]);
    let files = wardens_hub::bodies::FileBodies::of(&conn);
    let r = row(1, 1);
    hub_store::enqueue(&mut conn, &[job(EID, vec![r.clone()])], NOW, ROOMY).unwrap();
    let hash = address(&r.envelope);
    let BodyRead::Present(whole) = files.read(&EID, &hash).unwrap() else {
        panic!("the body is stored");
    };
    let len = whole.len() as u64;
    for range in [
        ByteRange::FromTo(3, 9),
        ByteRange::FromTo(len - 2, len + 9),
        ByteRange::From(5),
        ByteRange::Suffix(4),
        ByteRange::Suffix(len + 1),
    ] {
        let (first, last) = range.resolve(len).unwrap();
        let want = RangeRead::Slice {
            bytes: whole[first as usize..=last as usize].to_vec(),
            first,
            len,
        };
        assert_eq!(
            files.read_range(&EID, &hash, range).unwrap(),
            want,
            "{range:?}"
        );
    }
    for range in [ByteRange::From(len), ByteRange::Suffix(0)] {
        let got = files.read_range(&EID, &hash, range).unwrap();
        assert_eq!(got, RangeRead::Unsatisfiable { len }, "{range:?}");
    }
    std::fs::rename(files.address(&EID, &hash), files.env_path(&EID, &hash)).unwrap();
    let from = ByteRange::From(0);
    assert_eq!(
        files.read_range(&EID, &hash, from).unwrap(),
        RangeRead::Purged
    );
    let other = files.read_range(&EID, &[0xEE; 32], from).unwrap();
    assert_eq!(other, RangeRead::Missing);
}

/// SPEC.md "Ingest queue", Storage: staging an election's first body creates every directory the
/// writer may link into, also when an earlier process stopped halfway through them.
#[test]
fn staging_creates_the_fan_out_directories() {
    let files = dir_files(&tmpdir("body_files_fan_out"));
    let hex = wardens_protocol::wire::hex32(&EID);
    let dir = files.root().join(hex);
    std::fs::create_dir_all(dir.join("00")).unwrap();
    let staged = files.stage(&EID, b"body", 4).unwrap();
    for aa in 0..=u8::MAX {
        assert!(dir.join(format!("{aa:02x}")).is_dir(), "{aa:02x}");
    }
    files.link(&staged).unwrap();
    assert_eq!(
        std::fs::read(files.address(&EID, &staged.hash)).unwrap(),
        b"body"
    );
}
