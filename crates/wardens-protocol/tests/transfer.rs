//! Chunked transfer: ordered chunks under one frame id, one open transfer, bounded size, digest
//! checked on reassembly.
use wardens_protocol::transfer::{
    Reassembler, TransferError, chunks, chunks_of_parts, finish, needs_chunks, transfer_digest,
    transfer_digest_parts,
};
use wardens_protocol::wire::{CHUNK_BYTES, Chunk, HubToWarden, MAX_TRANSFER_BYTES, encode};

fn big_message() -> (Vec<u8>, Vec<Chunk>) {
    let msg = encode(&HubToWarden::Error {
        code: wardens_protocol::wire::ErrorCode::Internal,
        detail: "x".repeat(2 * CHUNK_BYTES + 123),
    })
    .unwrap();
    assert!(needs_chunks(&msg));
    let cs: Vec<Chunk> = chunks(&msg, transfer_digest(&msg)).collect();
    assert_eq!(cs.len(), 3);
    (msg, cs)
}

/// A message sent as two parts (a custody offer's shared head, one warden's own tail) chunks
/// and digests exactly as the joined message, at every split point.
#[test]
fn two_part_chunks_equal_the_joined_message() {
    let (msg, cs) = big_message();
    for split in [
        0,
        1,
        CHUNK_BYTES - 1,
        CHUNK_BYTES,
        CHUNK_BYTES + 7,
        msg.len() - 1,
        msg.len(),
    ] {
        let (head, tail) = msg.split_at(split);
        let d = transfer_digest_parts(head, tail);
        assert_eq!(d, transfer_digest(&msg));
        let parts: Vec<Chunk> = chunks_of_parts(head, tail, d).collect();
        assert_eq!(parts, cs, "split at {split}");
    }
}

#[test]
fn chunks_reassemble_to_the_message() {
    let (msg, cs) = big_message();
    let mut r = Reassembler::default();
    let mut out = None;
    for c in cs {
        assert!(c.data.len() <= CHUNK_BYTES);
        out = r.push(9, c).unwrap();
    }
    let (whole, digest) = out.expect("complete");
    assert_eq!(whole, msg);
    let decoded: HubToWarden = finish(&whole, &digest).unwrap();
    assert!(matches!(decoded, HubToWarden::Error { .. }));
    // The reassembler is free for the next transfer.
    let (_, cs) = big_message();
    assert!(r.push(10, cs[0].clone()).unwrap().is_none());
}

#[test]
fn reassembly_refuses_disorder_mixing_and_a_wrong_digest() {
    let (_, cs) = big_message();
    let mut r = Reassembler::default();
    assert_eq!(r.push(1, cs[1].clone()), Err(TransferError::Order));
    r.push(1, cs[0].clone()).unwrap();
    assert_eq!(r.push(2, cs[1].clone()), Err(TransferError::Interleaved));
    let mut other = cs[1].clone();
    other.total += 1;
    assert_eq!(r.push(1, other), Err(TransferError::Header));
    assert_eq!(r.push(1, cs[2].clone()), Err(TransferError::Order));
    let mut empty = cs[1].clone();
    empty.data.clear();
    assert_eq!(r.push(1, empty), Err(TransferError::Order));

    let mut r = Reassembler::default();
    let mut forged = cs.clone();
    for c in &mut forged {
        c.digest = [0; 32];
    }
    let mut out = None;
    for c in forged {
        out = r.push(3, c).unwrap();
    }
    let (whole, digest) = out.unwrap();
    assert_eq!(
        finish::<HubToWarden>(&whole, &digest).unwrap_err(),
        TransferError::Digest
    );
}

#[test]
fn reassembly_bounds_the_declared_size() {
    let chunk = |total: u64| Chunk {
        total,
        digest: [0; 32],
        offset: 0,
        data: vec![0; 16],
    };
    let mut r = Reassembler::default();
    let over = MAX_TRANSFER_BYTES as u64 + 1;
    assert_eq!(r.push(1, chunk(over)), Err(TransferError::Size(over)));
    // A message that fits one frame is never chunked.
    assert_eq!(r.push(1, chunk(16)), Err(TransferError::Size(16)));
    // Data past the declared total.
    let total = CHUNK_BYTES as u64 + 1;
    let mut c = chunk(total);
    c.data = vec![0; CHUNK_BYTES + 2];
    assert_eq!(r.push(1, c), Err(TransferError::Order));
}
