//! Seed file lifecycle (D8), copied from the compiled plan check (preflight F18), and AC11: no
//! per-package secret is ever stored (R3).
mod common;

use std::path::PathBuf;

use common::{Harness, assert_absent, election, read_node_seed};
use rand::SeedableRng;
use rand::rngs::ChaCha20Rng;
use wardens_crypto::lattice::expand_r;
use wardens_crypto::{KemDecapsKey, KemSeed, lattice_seed};
use wardens_node::secrets::{SecretError, SecretStore};
use wardens_protocol::complaint::complaint_inputs;
use wardens_protocol::package::parse_full_package;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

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

/// `K_i`, `seed_i` and the first 32 bytes of `r_i` of each package toward warden 1.
fn package_secrets(h: &Harness, seed: &[u8; 64], packages: &[Vec<u8>]) -> Vec<[Vec<u8>; 3]> {
    let dk = KemDecapsKey::from_seed(&KemSeed::from_bytes(seed));
    packages
        .iter()
        .map(|b| {
            let pkg = parse_full_package(&h.e.params, b).unwrap();
            let (_, ctx, _) = complaint_inputs(1, &pkg).unwrap();
            let ct = pkg.ct(1).unwrap();
            let k = dk.decaps(ct);
            let s = lattice_seed(&k, &ctx, 1);
            let r: Vec<u8> = expand_r(&s)[..32].iter().map(|x| *x as u8).collect();
            [k.as_bytes().to_vec(), s.to_vec(), r]
        })
        .collect()
}

fn assert_no_package_secret(h: &Harness, secrets: &[[Vec<u8>; 3]]) {
    for [k, s, r] in secrets {
        assert_absent(&h.dir, k, "K_i");
        assert_absent(&h.dir, s, "seed_i");
        assert_absent(&h.dir, r, "r_i");
    }
}

/// AC11: neither the tally (which re-decapsulates every counted package) nor anything before it
/// stores `K_i`, `seed_i` or `r_i`; after destruction nothing can be opened again.
#[tokio::test]
async fn no_package_secret_after_seed_destruction() {
    let mut h = Harness::new("ac11_published", election(&[0, 1, 2], 2, 2, 2, 3, 70));
    h.ready().await;
    let seed = read_node_seed(&h.dir, &h.e.eid()).unwrap();
    let batch = vec![
        h.ballot(0, &[1, 2]),
        h.ballot(1, &[3, 4]),
        h.ballot(2, &[0, 1]),
    ];
    let secrets = package_secrets(&h, &seed, &batch);
    h.commit(batch).await;
    let (_, out) = h.verified_tally().await;
    assert!(
        matches!(out, Some(WardenToHub::PartialResult(_))),
        "{out:?}"
    );
    assert_no_package_secret(&h, &secrets);
    let finished = HubToWarden::Finished {
        election_id: h.e.eid(),
    };
    assert_eq!(h.node.handle_push(finished).await, Some(WardenToHub::Ok));
    assert!(read_node_seed(&h.dir, &h.e.eid()).is_none());
    assert_no_package_secret(&h, &secrets);

    // Destroyed before its tally: the counted packages cannot be opened again.
    let mut h = Harness::new("ac11_destroyed", election(&[0, 1, 2], 2, 2, 1, 2, 71));
    h.ready().await;
    let seed = read_node_seed(&h.dir, &h.e.eid()).unwrap();
    let batch = vec![h.ballot(0, &[1]), h.ballot(1, &[1])];
    let secrets = package_secrets(&h, &seed, &batch);
    h.commit(batch).await;
    let (mine, proofs) = h.tally_start_ready().await;
    h.store_complaints(&mine, &proofs);
    let finished = HubToWarden::Finished {
        election_id: h.e.eid(),
    };
    assert_eq!(h.node.handle_push(finished).await, Some(WardenToHub::Ok));
    let req = h.freeze_request(vec![mine, h.sim_ready(2, &[]), h.sim_ready(3, &[])]);
    h.hub.with(|s| s.freeze_request = Some(req.clone()));
    match h
        .node
        .handle_push(HubToWarden::FreezeRequest { request: req })
        .await
    {
        Some(WardenToHub::Error { code, detail }) => {
            assert_eq!(code, ErrorCode::InvalidState);
            assert!(detail.contains("seed is destroyed"), "{detail}");
        }
        other => panic!("expected an error, got {other:?}"),
    }
    assert_eq!(h.count("SELECT COUNT(*) FROM tally_output"), 0);
    assert_no_package_secret(&h, &secrets);
}
