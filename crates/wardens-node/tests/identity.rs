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
