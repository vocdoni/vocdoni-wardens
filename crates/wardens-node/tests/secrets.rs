//! Seed file lifecycle (D8), copied from the compiled plan check (preflight F18).
use std::path::PathBuf;

use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::KemSeed;
use wardens_node::secrets::{SecretError, SecretStore};

fn tmpdir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("wardens-node")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn secret_store_write_read_destroy_idempotent() {
    let dir = tmpdir("secrets");
    let s = SecretStore::open(&dir).unwrap();
    let eid = [7u8; 32];
    let seed = KemSeed::generate(&mut ChaCha20Rng::seed_from_u64(1));
    s.write_seed(&eid, &seed).unwrap();
    assert!(matches!(
        s.write_seed(&eid, &seed),
        Err(SecretError::AlreadyExists)
    ));
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(
        s.dir()
            .join(format!("{}.seed", wardens_protocol::wire::hex32(&eid))),
    )
    .unwrap()
    .permissions()
    .mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_eq!(
        s.read_seed(&eid).unwrap().unwrap().as_bytes(),
        seed.as_bytes()
    );
    assert_eq!(s.list().unwrap(), vec![eid]);
    assert!(s.destroy(&eid).unwrap());
    assert!(!s.destroy(&eid).unwrap());
    assert!(s.read_seed(&eid).unwrap().is_none());
    assert!(s.list().unwrap().is_empty());
}

/// Ruling S5: an existing seed is never replaced, whether the seed file or a concurrent
/// writer's temporary file is in the way; a refused write leaves both untouched.
#[test]
fn seed_file_is_created_exclusively_and_never_replaced() {
    let dir = tmpdir("secrets_exclusive");
    let s = SecretStore::open(&dir).unwrap();
    let eid = [8u8; 32];
    let hex = wardens_protocol::wire::hex32(&eid);
    let mut r = ChaCha20Rng::seed_from_u64(2);
    let (a, b) = (KemSeed::generate(&mut r), KemSeed::generate(&mut r));
    s.write_seed(&eid, &a).unwrap();
    assert!(matches!(
        s.write_seed(&eid, &b),
        Err(SecretError::AlreadyExists)
    ));
    assert_eq!(s.read_seed(&eid).unwrap().unwrap().as_bytes(), a.as_bytes());
    assert!(!s.dir().join(format!("{hex}.seed.tmp")).exists());

    // Another writer's temporary file: refused, and that file is not touched.
    let eid2 = [9u8; 32];
    let tmp2 = s
        .dir()
        .join(format!("{}.seed.tmp", wardens_protocol::wire::hex32(&eid2)));
    std::fs::write(&tmp2, b.as_bytes()).unwrap();
    assert!(matches!(
        s.write_seed(&eid2, &a),
        Err(SecretError::AlreadyExists)
    ));
    assert_eq!(std::fs::read(&tmp2).unwrap(), b.as_bytes());
    assert!(s.read_seed(&eid2).unwrap().is_none());
}

/// A crash between `link(tmp, seed)` and `unlink(tmp)` leaves the tmp name as a second link to
/// the committed seed: start-up removes it without zeroing the seed.
#[test]
fn stale_tmp_link_to_the_seed_is_removed_without_zeroing_the_seed() {
    let dir = tmpdir("secrets_stale_link");
    let s = SecretStore::open(&dir).unwrap();
    let eid = [10u8; 32];
    let hex = wardens_protocol::wire::hex32(&eid);
    let seed = KemSeed::generate(&mut ChaCha20Rng::seed_from_u64(3));
    s.write_seed(&eid, &seed).unwrap();
    let tmp = s.dir().join(format!("{hex}.seed.tmp"));
    std::fs::hard_link(s.dir().join(format!("{hex}.seed")), &tmp).unwrap();
    // A plain stale tmp of another election is zeroed and removed as before.
    let other = s.dir().join(format!("{}.seed.tmp", "ab".repeat(32)));
    std::fs::write(&other, [0x5Au8; 64]).unwrap();
    drop(s);
    let s = SecretStore::open(&dir).unwrap();
    assert!(!tmp.exists() && !other.exists());
    assert_eq!(
        s.read_seed(&eid).unwrap().unwrap().as_bytes(),
        seed.as_bytes()
    );
}
