//! The tally opens each counted package parsing only this warden's slot (SPEC.md "Tally"): for
//! packages that passed admission it gives exactly the opening of the full parse, at every index.
mod common;

use common::*;
use wardens_crypto::KemDecapsKey;
use wardens_node::open_own_slot;
use wardens_protocol::package::{check_full_share, parse_full_package};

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
            let own = open_own_slot(&h.e.params, &h.e.matrix, index, &dk, p);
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
        assert!(open_own_slot(&h.e.params, &h.e.matrix, 6, &dk, &packages[0]).is_none());
    }
    assert!(
        opened > 0 && refused >= 5,
        "{opened} opened, {refused} refused"
    );
    // A truncated or foreign package opens nowhere.
    let dk = KemDecapsKey::from_seed(&node_seed);
    let p = &packages[0];
    assert!(open_own_slot(&h.e.params, &h.e.matrix, 1, &dk, &p[..p.len() - 1]).is_none());
    let mut other = p.clone();
    other[1] ^= 1;
    assert!(open_own_slot(&h.e.params, &h.e.matrix, 1, &dk, &other).is_none());
}
