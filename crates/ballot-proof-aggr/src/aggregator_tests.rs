//! Negative and kill tests for the record-binding table and the minimal aggregator. One
//! negative test per AIR-owned check (`REC-DIGEST`, `REC-LIVE`), one kill test per check:
//! turning the group off lets the same bad input through, proving the negative test fails
//! for the right reason. Shared fixture: `fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1)`
//! at `WHIR_B4`, three ballots, `DEFAULT_PROFILE`.

use std::time::Instant;

use ballot_sumcheck_proof::config::WHIR_B4;
use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::mode::BallotMode;
use wardens_ballot::testing::{Fixture, fixture_with_census};
use wardens_circuit::config::Val;
use wardens_protocol::package::Package;

use crate::aggregator::Aggregator;
use crate::config::{AggrError, DEFAULT_PROFILE};
use crate::groups;

fn bench_mode() -> BallotMode {
    BallotMode {
        num_fields: 8,
        min_value: 0,
        max_value: 3,
        unique_values: false,
        cost_exponent: 2,
        max_value_sum: 72,
        min_value_sum: 0,
        cost_from_weight: false,
        weighted: true,
    }
}

struct Chunk {
    aggregator: Aggregator,
    ballots: Vec<(Package, u64, Vec<u8>)>,
}

/// Three-ballot chunk at nu=5, WHIR_B4. `seed` varies the fixture for the other-election test.
fn three_ballot_chunk(seed: u64) -> (Chunk, std::sync::Arc<Fixture>) {
    let f: std::sync::Arc<Fixture> = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, seed);
    let agg = Aggregator::new(f.policy.clone(), WHIR_B4, DEFAULT_PROFILE).expect("aggregator");
    let votes = [
        ([3u64, 1, 0, 2, 3, 3, 0, 1], 7u64),
        ([2, 2, 1, 3, 0, 0, 1, 3], 5),
        ([0, 3, 3, 0, 2, 1, 0, 2], 3),
    ];
    let mut rng = StdRng::seed_from_u64(0xA55);
    let ballots: Vec<(Package, u64, Vec<u8>)> = votes
        .iter()
        .enumerate()
        .map(|(i, (v, w))| {
            let (_, pkg, wit) = f.ballot(i.min(5), v, *w, &mut rng);
            let bytes = agg.inner_ref().prove(&pkg, &wit, *w).expect("ballot prove");
            (pkg, *w, bytes)
        })
        .collect();
    (
        Chunk {
            aggregator: agg,
            ballots,
        },
        f,
    )
}

fn borrow(ballots: &[(Package, u64, Vec<u8>)]) -> Vec<(Package, u64, &[u8])> {
    ballots
        .iter()
        .map(|(p, w, b)| (p.clone(), *w, b.as_slice()))
        .collect()
}

#[test]
fn honest_chunk_proves_and_verifies() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let proof = chunk.aggregator.prove(0, &borrowed).expect("prove");
    chunk
        .aggregator
        .verify(0, &borrowed, &proof)
        .expect("verify honest");
}

#[test]
fn neg_record_word_altered_after_extraction() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let mut recs = chunk.aggregator.records(&borrowed).expect("extract");
    // Flip a non-header word of record 1 so the AIR's `live_m = live_b` stays true.
    let flip = chunk.aggregator.layout().mask_sums.start;
    recs[1].words[flip] ^= 1;
    let cap = chunk.aggregator.chunk_cap();
    let mut live = vec![Val::ZERO; cap];
    for cell in live.iter_mut().take(recs.len()) {
        *cell = Val::ONE;
    }
    let proof = chunk
        .aggregator
        .prove_with_records(0, recs, live, 3)
        .expect("tampered prove");
    match chunk.aggregator.verify(0, &borrowed, &proof) {
        Err(AggrError::Stark(_)) => {}
        other => panic!("expected Stark error on tampered record, got {other:?}"),
    }
}

#[test]
fn kill_record_word_binding() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let mut recs = chunk.aggregator.records(&borrowed).expect("extract");
    let flip = chunk.aggregator.layout().mask_sums.start;
    recs[1].words[flip] ^= 1;
    let cap = chunk.aggregator.chunk_cap();
    let mut live = vec![Val::ZERO; cap];
    for cell in live.iter_mut().take(recs.len()) {
        *cell = Val::ONE;
    }
    // With REC-DIGEST off on both sides, the transcript absorbs `[0u8; 32]` regardless of the
    // trace, so the tampered proof verifies: this proves the digest alone refused it above.
    let proof = groups::with_disabled(&["REC-DIGEST"], || {
        chunk
            .aggregator
            .prove_with_records(0, recs, live, 3)
            .expect("tampered prove")
    });
    groups::with_disabled(&["REC-DIGEST"], || {
        chunk
            .aggregator
            .verify(0, &borrowed, &proof)
            .expect("REC-DIGEST off accepts tamper")
    });
}

#[test]
fn neg_dead_slot_nonzero_record() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let mut recs = chunk.aggregator.records(&borrowed).expect("extract");
    // Fill a dead slot (slot 3) with record 0's words; liveness stays zero so the AIR does
    // not refuse it, but the digest differs from the verifier's all-zero dead slot.
    let mut dead = recs[0].clone();
    dead.set_slot(3);
    recs.push(dead);
    let cap = chunk.aggregator.chunk_cap();
    let mut live = vec![Val::ZERO; cap];
    for cell in live.iter_mut().take(3) {
        *cell = Val::ONE;
    }
    let proof = chunk
        .aggregator
        .prove_with_records(0, recs, live, 3)
        .expect("dead-slot tampered prove");
    match chunk.aggregator.verify(0, &borrowed, &proof) {
        Err(AggrError::Stark(_)) => {}
        other => panic!("expected Stark refusal on dead-slot tamper, got {other:?}"),
    }
}

#[test]
fn neg_live_slot_cleared() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let recs = chunk.aggregator.records(&borrowed).expect("extract");
    let cap = chunk.aggregator.chunk_cap();
    let mut live = vec![Val::ZERO; cap];
    for cell in live.iter_mut().take(3) {
        *cell = Val::ONE;
    }
    live[2] = Val::ZERO; // clear the last live slot's liveness cell
    let proof = chunk
        .aggregator
        .prove_with_records(0, recs, live, 3)
        .expect("liveness-cleared prove");
    match chunk.aggregator.verify(0, &borrowed, &proof) {
        Err(AggrError::Stark(_)) => {}
        other => panic!("expected Stark refusal on cleared liveness, got {other:?}"),
    }
}

#[test]
fn neg_liveness_not_boolean() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let recs = chunk.aggregator.records(&borrowed).expect("extract");
    let cap = chunk.aggregator.chunk_cap();
    let mut live = vec![Val::ZERO; cap];
    for cell in live.iter_mut().take(3) {
        *cell = Val::ONE;
    }
    // A dead slot holds `live_b = 2`. The release-mode prover builds a proof without checking
    // the constraint; the verifier runs on the same tampered column, so the digest matches
    // and only REC-LIVE's boolean check refuses it (`kill_liveness` is the matched kill).
    live[4] = Val::from_u64(2);
    let proof = chunk
        .aggregator
        .prove_with_records(0, recs.clone(), live.clone(), 3)
        .expect("release prover builds");
    match chunk
        .aggregator
        .verify_with_records(0, &recs, &live, &proof)
    {
        Err(AggrError::Stark(_)) => {}
        other => panic!("expected Stark refusal on non-boolean liveness, got {other:?}"),
    }
}

#[test]
fn kill_liveness() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let recs = chunk.aggregator.records(&borrowed).expect("extract");
    let cap = chunk.aggregator.chunk_cap();
    let mut live = vec![Val::ZERO; cap];
    for cell in live.iter_mut().take(3) {
        *cell = Val::ONE;
    }
    live[4] = Val::from_u64(2);
    // With REC-LIVE off on both sides, the AIR drops the boolean shape; the verifier runs on
    // the same tampered column (the digest is the same) and the proof verifies.
    let recs_clone = recs.clone();
    let live_clone = live.clone();
    let proof = groups::with_disabled(&["REC-LIVE"], || {
        chunk
            .aggregator
            .prove_with_records(0, recs_clone, live_clone, 3)
            .expect("REC-LIVE off prove")
    });
    groups::with_disabled(&["REC-LIVE"], || {
        chunk
            .aggregator
            .verify_with_records(0, &recs, &live, &proof)
            .expect("REC-LIVE off accepts non-boolean liveness")
    });
}

#[test]
fn neg_reordered_ballot_list() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let proof = chunk.aggregator.prove(0, &borrowed).expect("prove");
    let swapped: Vec<(Package, u64, &[u8])> = vec![
        (borrowed[1].0.clone(), borrowed[1].1, borrowed[1].2),
        (borrowed[0].0.clone(), borrowed[0].1, borrowed[0].2),
        (borrowed[2].0.clone(), borrowed[2].1, borrowed[2].2),
    ];
    match chunk.aggregator.verify(0, &swapped, &proof) {
        Err(AggrError::Stark(_)) | Err(AggrError::Record { .. }) => {}
        other => panic!("expected refusal on reordered list, got {other:?}"),
    }
}

#[test]
fn neg_count_mismatch() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let proof = chunk.aggregator.prove(0, &borrowed).expect("prove");
    // Fewer ballots.
    let fewer: Vec<(Package, u64, &[u8])> = borrowed[..2].to_vec();
    assert!(matches!(
        chunk.aggregator.verify(0, &fewer, &proof),
        Err(AggrError::CountMismatch)
    ));
    // More ballots (duplicate the last).
    let mut more = borrowed.clone();
    more.push((borrowed[2].0.clone(), borrowed[2].1, borrowed[2].2));
    assert!(matches!(
        chunk.aggregator.verify(0, &more, &proof),
        Err(AggrError::CountMismatch)
    ));
    // C + 1 against a header that claims that count: verify's `count ≤ C` refuses.
    let cap = chunk.aggregator.chunk_cap();
    let forged = {
        let mut p = crate::wire::decode_aggregate(&proof).expect("decode");
        p.count = (cap + 1) as u32;
        crate::wire::encode_aggregate(&p).expect("encode")
    };
    let big = {
        let mut v = borrowed.clone();
        for _ in 0..(cap - borrowed.len() + 1) {
            v.push((borrowed[0].0.clone(), borrowed[0].1, borrowed[0].2));
        }
        v
    };
    match chunk.aggregator.verify(0, &big, &forged) {
        Err(AggrError::Shape { .. }) => {}
        other => panic!("expected Shape on C+1 ballots, got {other:?}"),
    }
}

#[test]
fn neg_other_chunk_index() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let proof = chunk.aggregator.prove(0, &borrowed).expect("prove");
    // verify with chunk_index + 1: the aggregate's header names 0, so refuse before the
    // STARK walks (Shape).
    match chunk.aggregator.verify(1, &borrowed, &proof) {
        Err(AggrError::Shape { .. }) => {}
        other => panic!("expected Shape on mismatched chunk_index header, got {other:?}"),
    }
    // A header forged to name `1` while the verifier also asks `1`: the public values the
    // verifier builds include the chunk index, so the STARK refuses.
    let forged = {
        let mut p = crate::wire::decode_aggregate(&proof).expect("decode");
        p.chunk_index = 1;
        crate::wire::encode_aggregate(&p).expect("encode")
    };
    match chunk.aggregator.verify(1, &borrowed, &forged) {
        Err(AggrError::Stark(_)) => {}
        other => panic!("expected Stark refusal on forged chunk_index, got {other:?}"),
    }
}

#[test]
fn neg_other_election() {
    let (chunk, _f1) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let proof = chunk.aggregator.prove(0, &borrowed).expect("prove");
    // Second fixture (seed 2) has its own election id and params digest.
    let f2: std::sync::Arc<Fixture> = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 2);
    let other = Aggregator::new(f2.policy.clone(), WHIR_B4, DEFAULT_PROFILE).expect("aggregator");
    assert!(matches!(
        other.verify(0, &borrowed, &proof),
        Err(AggrError::ParamsDigestMismatch)
    ));
}

#[test]
fn per_ballot_record_cost() {
    let (chunk, _f) = three_ballot_chunk(1);
    let borrowed = borrow(&chunk.ballots);
    let proof = chunk.aggregator.prove(0, &borrowed).expect("prove");
    let start = Instant::now();
    chunk
        .aggregator
        .verify(0, &borrowed, &proof)
        .expect("verify");
    let elapsed = start.elapsed();
    let per = elapsed.as_micros() / (borrowed.len() as u128).max(1);
    eprintln!("per-ballot record cost (nu=5, B4): {} us", per);
}
