//! The identity key file: created 0600 in a 0700 data dir, and refused when another user could
//! read or replace it.
mod common;

use std::os::unix::fs::PermissionsExt;

use common::tmpdir;
use wardens_node::identity::{identity_path, load_or_create};

fn mode(p: &std::path::Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

#[test]
fn a_new_key_is_0600_in_a_0700_data_dir() {
    let dir = tmpdir("identity_new").join("data");
    let sk = load_or_create(&dir).unwrap();
    assert_eq!(mode(&dir), 0o700);
    assert_eq!(mode(&identity_path(&dir)), 0o600);
    let again = load_or_create(&dir).unwrap();
    assert_eq!(again.public_key(), sk.public_key());
}

#[test]
fn a_key_readable_by_others_is_refused() {
    let dir = tmpdir("identity_mode");
    load_or_create(&dir).unwrap();
    let path = identity_path(&dir);
    for m in [0o644, 0o640, 0o604, 0o400, 0o700] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        let Err(err) = load_or_create(&dir) else {
            panic!("mode {m:o} accepted");
        };
        assert!(err.to_string().contains("mode"), "{err}");
    }
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    load_or_create(&dir).unwrap();
}

#[test]
fn a_key_that_is_not_a_regular_file_is_refused() {
    let dir = tmpdir("identity_type");
    std::fs::create_dir(identity_path(&dir)).unwrap();
    let Err(err) = load_or_create(&dir) else {
        panic!("a directory accepted");
    };
    assert!(err.to_string().contains("regular file"), "{err}");
}

#[test]
fn an_existing_data_dir_is_tightened_to_0700() {
    let dir = tmpdir("identity_dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    wardens_node::identity::create_data_dir(&dir).unwrap();
    assert_eq!(mode(&dir), 0o700);
}

/// Without `/proc` the effective uid comes from a file this process creates in the data dir;
/// when that fails too the key is refused (fail closed), never checked against the data dir's
/// owner.
#[cfg(feature = "test-hooks")]
#[test]
fn without_proc_the_uid_comes_from_a_probe_file_or_the_key_is_refused() {
    use std::os::unix::fs::MetadataExt;
    use wardens_node::identity::load_or_create_from;
    let dir = tmpdir("identity_no_proc");
    let sk = load_or_create(&dir).unwrap();
    let no_proc = dir.join("no-such-status");
    let again = load_or_create_from(&dir, &no_proc).unwrap();
    assert_eq!(again.public_key(), sk.public_key());
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(
        names,
        vec![std::ffi::OsString::from("identity.key")],
        "probe removed"
    );
    // A data dir this process cannot write to: no probe, no uid, no key. Root writes anyway.
    if std::fs::metadata(identity_path(&dir)).unwrap().uid() == 0 {
        return;
    }
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = load_or_create_from(&dir, &no_proc);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let Err(err) = r else {
        panic!("a key accepted without an effective uid");
    };
    assert!(err.to_string().contains("effective uid"), "{err}");
    // With /proc readable the same dir still works.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let r = load_or_create(&dir);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(r.is_ok(), "{:?}", r.err());
}
