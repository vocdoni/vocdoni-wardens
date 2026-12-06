//! The flag-key ceremony at the warden (hidden revotes): it acks a tag only when it decapsulates
//! the hub's encapsulation to its election key, re-sends the same ack, and drops the row with
//! its seed.
mod common;

use common::*;
use wardens_crypto::{EncapsKey, flag_key, flag_tag, os_rng};
use wardens_protocol::state::ElectionState;
use wardens_protocol::wire::{ErrorCode, HubToWarden, WardenToHub};

/// The hub's side: `(ct, tag)` for warden `index` of the harness election.
fn draw(h: &Harness, index: u8) -> (Vec<u8>, [u8; 32]) {
    let ek = EncapsKey::from_bytes(&h.node_key.as_ref().unwrap().ek).unwrap();
    let (ct, ss) = ek.encaps(&mut os_rng());
    let kf = flag_key(index, &ss, &h.e.eid());
    (ct.as_bytes().to_vec(), flag_tag(index, &kf))
}

fn push(h: &Harness, index: u8, ct: &[u8], tag: [u8; 32]) -> HubToWarden {
    HubToWarden::FlagKey {
        election_id: h.e.eid(),
        index,
        ct: ct.to_vec(),
        tag,
    }
}

fn refused(r: Option<WardenToHub>) -> ErrorCode {
    match r {
        Some(WardenToHub::Error { code, .. }) => code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn the_warden_acks_only_a_tag_it_can_open_and_drops_it_with_its_seed() {
    let e = verified_election(&[0, 1, 2], 2, 2, 1, 2, 51);
    let mut h = Harness::new("flag_keys", e);
    h.node = open_verified_node(&h.dir, &h.hub, &h.e);
    h.ready().await;
    let (ct, tag) = draw(&h, 1);

    // A tag that is not the decapsulated key's, or another index, is refused and not stored.
    let mut wrong = tag;
    wrong[0] ^= 1;
    assert_eq!(
        refused(h.node.handle_push(push(&h, 1, &ct, wrong)).await),
        ErrorCode::BadRequest
    );
    assert_eq!(
        refused(h.node.handle_push(push(&h, 2, &ct, tag)).await),
        ErrorCode::BadRequest
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM flag_keys"), 0);

    let Some(WardenToHub::FlagKeyAck(ack)) = h.node.handle_push(push(&h, 1, &ct, tag)).await else {
        panic!("expected a flag-key ack");
    };
    assert_eq!((ack.index, ack.tag), (1, tag));
    ack.verify(&h.e.params, &trusted_all()).unwrap();
    // The same push gets the same signed bytes; another encapsulation is a conflict.
    assert_eq!(
        h.node.handle_push(push(&h, 1, &ct, tag)).await,
        Some(WardenToHub::FlagKeyAck(ack))
    );
    let (ct2, tag2) = draw(&h, 1);
    assert_eq!(
        refused(h.node.handle_push(push(&h, 1, &ct2, tag2)).await),
        ErrorCode::Conflict
    );
    // Only the encapsulation and the tag are stored, never Kf.
    assert_eq!(h.count("SELECT COUNT(*) FROM flag_keys"), 1);

    let done = HubToWarden::Finished {
        election_id: h.e.eid(),
    };
    h.hub
        .with(|s| s.info.as_mut().unwrap().state = ElectionState::Finished);
    assert_eq!(h.node.handle_push(done).await, Some(WardenToHub::Ok));
    assert_eq!(h.count("SELECT COUNT(*) FROM flag_keys"), 0);
}

#[tokio::test]
async fn the_warden_refuses_a_verified_ceremony_below_the_liveness_margin() {
    // nu = 3, theta = 2 is under nu >= 3 theta - 2 (B12): no seed, no key.
    let mut e = election(&[0, 1, 2], 2, 2, 1, 2, 52);
    e.params.flags |= wardens_protocol::params::FLAG_VERIFIED;
    let h = Harness::new("flag_margin", e);
    assert_eq!(
        refused(h.node.handle_push(h.e.ceremony_request()).await),
        ErrorCode::InvalidParams
    );
    assert_eq!(h.count("SELECT COUNT(*) FROM elections"), 0);
}
