//! The tally opens each counted package parsing only this warden's slot (SPEC.md "Tally"): for
//! packages that passed admission it gives exactly the opening of the full parse, at every index.
mod common;

use common::*;
use wardens_crypto::KemDecapsKey;
use wardens_node::open_own_slot;
use wardens_protocol::error::OpenError;
use wardens_protocol::package::{check_full_share, parse_full_package, public_form};

#[tokio::test]
async fn own_slot_openings_equal_full_parse_openings_at_every_index() {
    let members = [0, 1, 2, 3, 4];
    let mut h = Harness::new("own_slot", election(&members, 3, 3, 3, 4, 95));
    h.ready().await;
    let node_seed =
        wardens_crypto::KemSeed::from_bytes(&read_node_seed(&h.dir, &h.e.eid()).unwrap());
    let mut packages = vec![h.ballot(0, &[1, 2, 3]), h.ballot(1, &[0, 0, 7])];
    for i in 1..=5u8 {
        packages.push(h.bad_ballot(2, &[1, 1, 1], i));
        packages.push(h.bad_t0_ballot(3, &[2, 2, 2], i));
    }
    let (mut opened, mut refused) = (0, 0);
    for index in 1..=5u8 {
        let seed = if index == 1 {
            &node_seed
        } else {
            h.e.seed(index)
        };
        let dk = KemDecapsKey::from_seed(seed);
        for p in &packages {
            let full = parse_full_package(&h.e.params, p)
                .ok()
                .and_then(|pkg| check_full_share(&h.e.params, &h.e.matrix, index, &dk, &pkg).ok());
            let (public, ct) = (
                public(&h, p),
                own_cts(&h.e.params, index, std::slice::from_ref(p)),
            );
            let own = open_own_slot(&h.e.params, &h.e.matrix, index, &dk, &public, &ct[0])
                .expect("the package's own ciphertext binds");
            match (full, own) {
                (Some(a), Some(b)) => {
                    assert_eq!(a.s.as_slice(), b.s.as_slice(), "index {index}");
                    assert_eq!(a.r.as_slice(), b.r.as_slice(), "index {index}");
                    opened += 1;
                }
                (None, None) => refused += 1,
                (a, b) => panic!("index {index}: full {} own {}", a.is_some(), b.is_some()),
            }
        }
        // Outside the committee nothing opens.
        let (public, ct) = (
            public(&h, &packages[0]),
            &own_cts(&h.e.params, 1, &packages)[0],
        );
        assert!(matches!(
            open_own_slot(&h.e.params, &h.e.matrix, 6, &dk, &public, ct),
            Ok(None)
        ));
    }
    assert!(
        opened > 0 && refused >= 5,
        "{opened} opened, {refused} refused"
    );
    // A truncated or foreign package, the full form or another slot's ciphertext opens nowhere.
    let dk = KemDecapsKey::from_seed(&node_seed);
    let (full, p) = (&packages[0], &public(&h, &packages[0]));
    let ct = &own_cts(&h.e.params, 1, &packages)[0];
    let open = |bytes: &[u8], ct: &[u8]| open_own_slot(&h.e.params, &h.e.matrix, 1, &dk, bytes, ct);
    assert!(matches!(open(p, ct), Ok(Some(_))));
    assert!(matches!(open(&p[..p.len() - 1], ct), Ok(None)));
    let mut other = p.clone();
    other[1] ^= 1;
    assert!(matches!(open(&other, ct), Ok(None)));
    assert!(matches!(open(full, ct), Ok(None)));
    // A ciphertext not bound to `cd_1` is told apart: a storage fault, not a slot that fails.
    let foreign = &own_cts(&h.e.params, 2, &packages)[0];
    assert_eq!(open(p, foreign).err(), Some(OpenError::CtMismatch));
    assert_eq!(open(p, &ct[1..]).err(), Some(OpenError::CtMismatch));
}

fn public(h: &Harness, full: &[u8]) -> Vec<u8> {
    public_form(&h.e.params, full).unwrap()
}
