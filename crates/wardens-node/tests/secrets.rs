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
