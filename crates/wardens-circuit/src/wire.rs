//! Proof wire format and size caps: `PROOF_VERSION || postcard(BatchProof)`. Decoding checks the
//! size cap first and rejects trailing or missing bytes, non-canonical encodings and commitments
//! that are not caps of the profile's size.

use p3_batch_stark::config::Commitment;
use p3_batch_stark::{BatchCommitments, BatchProof};
use wardens_ballot::params::{LEGACY_PROOF_SUITES, PROOF_SUITE};

use crate::bounded::{self, BoundedError};
use crate::config::{Config, ballot_profile};

/// The lattice ballot statement in the `0xB7` layout under the P64x4q29 profile. The bytes
/// `0x01` to `0x06`, `0x12` to `0x16`, `0xA5` and `0xB4` are reserved and refused; a proof with
/// any other version than the one asked for gets `WireError::Version`.
pub const PROOF_VERSION: u8 = 0xB7;
/// The same statement in the earlier layout under P16x4 (`0xB5`) and P64x4 (`0xB6`), of earlier
/// elections: verified, never made.
pub const LEGACY_PROOF_VERSIONS: [u8; 2] = [0xB5, 0xB6];
/// At least twice the largest honest proof (`largest_honest_proofs_fit_the_cap`); the protocol's
/// admission cap is the same constant.
pub const MAX_PROOF_BYTES: usize = wardens_protocol::wire::MAX_PROOF_BYTES;
/// Memory the decoder may build per proof byte (SPEC.md "Untrusted input"). Honest proofs need
/// about 1.5; without the bound a crafted proof makes postcard build about 24.
pub const DECODE_MEMORY_PER_BYTE: usize = 3;
// The ballot rules digest names these versions.
const _: () = assert!(
    PROOF_VERSION == PROOF_SUITE[0]
        && LEGACY_PROOF_VERSIONS[0] == LEGACY_PROOF_SUITES[0][0]
        && LEGACY_PROOF_VERSIONS[1] == LEGACY_PROOF_SUITES[2][0]
);

#[derive(Debug, thiserror::Error)]
pub enum WireError {
    #[error("proof is {0} bytes, over the {MAX_PROOF_BYTES}-byte cap")]
    TooLarge(usize),
    #[error("proof bytes are truncated")]
    Truncated,
    #[error("unsupported proof version {0}")]
    Version(u8),
    #[error("proof encoding: {0}")]
    Postcard(postcard::Error),
    #[error("trailing bytes after the proof")]
    TrailingBytes,
    #[error("proof bytes are not the proof's own encoding")]
    NonCanonical,
    #[error("proof announces {0} instances")]
    InstanceCount(usize),
    #[error("proof would decode to more than {DECODE_MEMORY_PER_BYTE} bytes of memory per byte")]
    DecodeMemory,
    #[error("a commitment is a cap of {0} digests, not the profile's")]
    Cap(usize),
}

/// Digests in every commitment of a proof of `version`: `2^cap_height` of its profile.
const fn cap_digests(version: u8) -> Option<usize> {
    match ballot_profile(version) {
        Some(p) => Some(1 << p.fri.cap_height),
        None => None,
    }
}

/// Every commitment of the batch is a cap of exactly `digests` digests. p3 indexes a cap and
/// ignores digests past the profile's, so without this one proof would have many encodings.
fn check_batch_caps(
    c: &BatchCommitments<Commitment<Config>>,
    digests: usize,
) -> Result<(), WireError> {
    let caps = [
        Some(&c.main),
        c.permutation.as_ref(),
        Some(&c.quotient_chunks),
    ];
    check_caps(
        caps.into_iter().chain([c.random.as_ref()]).flatten(),
        digests,
    )
}

fn check_caps<'a>(
    caps: impl IntoIterator<Item = &'a Commitment<Config>>,
    digests: usize,
) -> Result<(), WireError> {
    match caps.into_iter().find(|c| c.num_roots() != digests) {
        Some(c) => Err(WireError::Cap(c.num_roots())),
        None => Ok(()),
    }
}

/// Encodes `p` as `PROOF_VERSION || postcard(p)`; there is no encoder for the legacy version.
pub fn encode_proof(p: &BatchProof<Config>) -> Result<Vec<u8>, WireError> {
    let body = postcard::to_allocvec(p).map_err(WireError::Postcard)?;
    let mut out = vec![PROOF_VERSION];
    out.extend_from_slice(&body);
    if out.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(out.len()));
    }
    Ok(out)
}

/// The body after the size cap and the version byte, which must be `version`, and the cap size
/// of that version.
fn body(bytes: &[u8], version: u8) -> Result<(&[u8], usize), WireError> {
    if bytes.len() > MAX_PROOF_BYTES {
        return Err(WireError::TooLarge(bytes.len()));
    }
    let (&v, body) = bytes.split_first().ok_or(WireError::Truncated)?;
    match cap_digests(v) {
        Some(digests) if v == version => Ok((body, digests)),
        _ => Err(WireError::Version(v)),
    }
}

/// [`decode_proof_as`] for a statement of `instances` tables. The commitments' caps and the
/// instance count, read right after them, are checked before any instance is built: empty
/// instances are the cheapest bytes for a crafted proof to make the decoder allocate.
pub fn decode_proof_for(
    bytes: &[u8],
    instances: usize,
    version: u8,
) -> Result<BatchProof<Config>, WireError> {
    let (body, digests) = body(bytes, version)?;
    let (commitments, rest): (BatchCommitments<Commitment<Config>>, _) =
        postcard::take_from_bytes(body).map_err(WireError::Postcard)?;
    check_batch_caps(&commitments, digests)?;
    let (n, _): (usize, _) = postcard::take_from_bytes(rest).map_err(WireError::Postcard)?;
    if n != instances {
        return Err(WireError::InstanceCount(n));
    }
    decode_proof_as(bytes, version)
}

/// Decodes untrusted proof bytes of the current version.
pub fn decode_proof(bytes: &[u8]) -> Result<BatchProof<Config>, WireError> {
    decode_proof_as(bytes, PROOF_VERSION)
}

/// Decodes untrusted proof bytes of `version`, [`PROOF_VERSION`] or a [`LEGACY_PROOF_VERSIONS`].
pub fn decode_proof_as(bytes: &[u8], version: u8) -> Result<BatchProof<Config>, WireError> {
    let (body, digests) = body(bytes, version)?;
    let (proof, remainder) = take_proof_body(body).map_err(|e| match e {
        BoundedError::Budget => WireError::DecodeMemory,
        BoundedError::Postcard(e) => WireError::Postcard(e),
    })?;
    if !remainder.is_empty() {
        return Err(WireError::TrailingBytes);
    }
    if !is_canonical_length(&proof, body) {
        return Err(WireError::NonCanonical);
    }
    check_proof_caps(&proof, digests)?;
    Ok(proof)
}

/// Every commitment of `p`, of the batch and of every FRI round, is a cap of exactly `digests`
/// digests (`2^cap_height` of the profile it was proved under).
pub fn check_proof_caps(p: &BatchProof<Config>, digests: usize) -> Result<(), WireError> {
    check_batch_caps(&p.commitments, digests)?;
    check_caps(&p.opening_proof.1.commit_phase_commits, digests)
}

/// postcard-decodes a proof from the front of `body`, refusing before it is built any proof that
/// needs more than [`DECODE_MEMORY_PER_BYTE`] bytes of memory per byte of `body`.
pub fn take_proof_body(body: &[u8]) -> Result<(BatchProof<Config>, &[u8]), BoundedError> {
    let budget = DECODE_MEMORY_PER_BYTE
        .saturating_mul(body.len())
        .saturating_add(size_of::<BatchProof<Config>>());
    let (proof, rest, _) = bounded::take_from_bytes(body, budget)?;
    Ok((proof, rest))
}

/// Whether `body`, which decoded to `proof`, is as long as `proof`'s own encoding. That is the
/// [`Exact`] check: postcard's only non-canonical forms are overlong varints (its decoder refuses
/// bad bools, tags and varint tails, Goldilocks refuses values `>= p`, and no proof type
/// normalises), and no form is shorter, so any non-canonical body is longer.
fn is_canonical_length(proof: &BatchProof<Config>, body: &[u8]) -> bool {
    postcard::experimental::serialized_size(proof) == Ok(body.len())
}

/// A postcard flavor that compares what it is fed with `expected` and finalizes to whether the two
/// match exactly. postcard decodes overlong varints, so `serialize_with_flavor(&decoded,
/// Exact::new(bytes)) == Ok(true)` is what makes one value have one accepted byte string.
pub struct Exact<'a>(&'a [u8]);

impl<'a> Exact<'a> {
    pub fn new(expected: &'a [u8]) -> Self {
        Self(expected)
    }
}

impl postcard::ser_flavors::Flavor for Exact<'_> {
    type Output = bool;

    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        match self.0.strip_prefix(data) {
            Some(rest) => {
                self.0 = rest;
                Ok(())
            }
            None => Err(postcard::Error::SerializeBufferFull),
        }
    }

    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        self.try_extend(&[data])
    }

    fn finalize(self) -> postcard::Result<bool> {
        Ok(self.0.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use p3_batch_stark::CommonData;
    use rand::rngs::StdRng;
    use rand::{Rng, RngExt, SeedableRng};

    use super::*;
    use crate::config::{ProverConfig, PublicConfig};
    use crate::stark::{prove, setup, verify};
    use crate::toy::{Batch, Table, push_cube_pair};

    #[test]
    fn exact_flavor_matches_one_encoding() {
        let enc = |v: &(u64, Vec<u8>), b: &[u8]| postcard::serialize_with_flavor(v, Exact::new(b));
        let v = (3u64, vec![7u8, 8]);
        let bytes = postcard::to_allocvec(&v).unwrap();
        assert_eq!(bytes, [3, 2, 7, 8]);
        assert_eq!(enc(&v, &bytes), Ok(true));
        // The overlong varint postcard still decodes to the same value.
        let long = [0x83, 0x00, 2, 7, 8];
        assert_eq!(postcard::from_bytes::<(u64, Vec<u8>)>(&long).unwrap(), v);
        assert_ne!(enc(&v, &long), Ok(true));
        assert_ne!(enc(&v, &bytes[..3]), Ok(true));
        assert_eq!(enc(&v, &[3, 2, 7, 8, 0]), Ok(false));
    }

    struct Fixture {
        airs: Vec<Table>,
        heights: Vec<usize>,
        common: CommonData<Config>,
        bytes: Vec<u8>,
    }

    fn fixture() -> Fixture {
        let mut batch = Batch {
            airs: vec![],
            traces: vec![],
        };
        push_cube_pair(&mut batch, 128);
        let heights = batch.heights();
        let pd = setup(&PublicConfig::new(), &batch.airs, &heights).unwrap();
        let pvs = vec![vec![]; batch.airs.len()];
        let proof = prove(
            &ProverConfig::seeded(11),
            &pd,
            &batch.airs,
            &batch.traces,
            &pvs,
        )
        .unwrap();
        let bytes = encode_proof(&proof).unwrap();
        Fixture {
            airs: batch.airs,
            heights,
            common: pd.common,
            bytes,
        }
    }

    impl Fixture {
        /// Decodes and verifies `bytes`; `Err(())` if any step panicked.
        fn check(&self, bytes: &[u8]) -> Result<Result<(), String>, ()> {
            catch_unwind(AssertUnwindSafe(|| {
                let proof = decode_proof(bytes).map_err(|e| e.to_string())?;
                let pvs = vec![vec![]; self.airs.len()];
                verify(
                    &PublicConfig::new(),
                    &self.common,
                    &self.airs,
                    &self.heights,
                    &proof,
                    &pvs,
                )
                .map_err(|e| e.to_string())
            }))
            .map_err(|_| ())
        }

        fn assert_rejected(&self, bytes: &[u8], what: &str) {
            match self.check(bytes) {
                Ok(Err(_)) => {}
                Ok(Ok(())) => panic!("{what}: accepted"),
                Err(()) => panic!("{what}: panicked"),
            }
        }
    }

    #[test]
    fn valid_proof_round_trips_and_verifies() {
        let f = fixture();
        assert_eq!(f.bytes[0], PROOF_VERSION);
        assert!(matches!(f.check(&f.bytes), Ok(Ok(()))));
    }

    #[test]
    fn truncated_proofs_are_rejected() {
        let f = fixture();
        let n = f.bytes.len();
        for cut in [0, 1, 2, n / 2, n - 8, n - 1] {
            f.assert_rejected(&f.bytes[..cut], &format!("cut at {cut}"));
        }
    }

    #[test]
    fn oversize_proof_is_rejected_before_decoding() {
        let f = fixture();
        let mut big = f.bytes.clone();
        big.resize(MAX_PROOF_BYTES + 1, 0);
        assert!(matches!(
            decode_proof(&big),
            Err(WireError::TooLarge(n)) if n == MAX_PROOF_BYTES + 1
        ));
        f.assert_rejected(&big, "oversize");
    }

    #[test]
    fn trailing_byte_is_rejected() {
        let f = fixture();
        let mut bytes = f.bytes.clone();
        bytes.push(0);
        assert!(matches!(
            decode_proof(&bytes),
            Err(WireError::TrailingBytes)
        ));
    }

    /// The last `degree_bits` (17 bytes before the end, ahead of the two PoW witnesses) spelled
    /// as a two-byte varint decodes to the same proof and is refused.
    #[test]
    fn overlong_varint_is_rejected() {
        let f = fixture();
        let at = f.bytes.len() - 18;
        assert!(f.bytes[at] < 0x80, "a one-byte varint");
        let mut long = f.bytes[..at].to_vec();
        long.extend([f.bytes[at] | 0x80, 0x00]);
        long.extend_from_slice(&f.bytes[at + 1..]);
        let last = |b: &[u8]| {
            postcard::from_bytes::<BatchProof<Config>>(&b[1..])
                .unwrap()
                .degree_bits
                .last()
                .copied()
        };
        assert_eq!(last(&long), last(&f.bytes));
        assert!(matches!(decode_proof(&long), Err(WireError::NonCanonical)));
    }

    /// The length check agrees with the byte-exact [`Exact`] oracle on the honest proof, on a
    /// lengthened byte (an overlong varint where it is one) at every position and on random byte
    /// mutations, whenever the result still decodes.
    #[test]
    fn canonical_length_check_matches_the_exact_oracle() {
        let f = fixture();
        let body = &f.bytes[1..];
        let verdicts = |b: &[u8]| -> Option<(bool, bool)> {
            let (p, rest) = postcard::take_from_bytes::<BatchProof<Config>>(b).ok()?;
            let b = &b[..b.len() - rest.len()];
            let exact = postcard::serialize_with_flavor(&p, Exact::new(b)) == Ok(true);
            Some((is_canonical_length(&p, b), exact))
        };
        assert_eq!(verdicts(body), Some((true, true)));
        let mut overlong = 0;
        for at in 0..body.len() {
            let mut long = body[..at].to_vec();
            long.extend([body[at] | 0x80, 0x00]);
            long.extend_from_slice(&body[at + 1..]);
            if let Some((len, exact)) = verdicts(&long) {
                assert_eq!(len, exact, "overlong at {at}");
                overlong += usize::from(!exact);
            }
        }
        assert!(overlong > 0, "no overlong encoding decoded");
        let mut rng = StdRng::seed_from_u64(0x5eed_0003);
        let mut decoded = 0;
        for _ in 0..3000 {
            let mut b = body.to_vec();
            let pos = rng.random_range(0..b.len());
            b[pos] ^= rng.random_range(1..=255u8);
            if let Some((len, exact)) = verdicts(&b) {
                assert_eq!(len, exact, "mutation at {pos}");
                decoded += 1;
            }
        }
        assert!(decoded > 0);
    }

    /// The reserved version bytes, two never used and the legacy one, which only
    /// [`decode_proof_as`] with that version takes.
    #[test]
    fn wrong_version_is_rejected() {
        let f = fixture();
        let earlier = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x12, 0x13, 0x14, 0x15, 0x16, 0xA5, 0xB4,
        ];
        for v in (earlier.into_iter())
            .chain([0, 0xff, 0xB8])
            .chain(LEGACY_PROOF_VERSIONS)
        {
            let mut bytes = f.bytes.clone();
            bytes[0] = v;
            assert!(matches!(decode_proof(&bytes), Err(WireError::Version(x)) if x == v));
            let res = decode_proof_for(&bytes, f.airs.len(), PROOF_VERSION);
            assert!(matches!(res, Err(WireError::Version(x)) if x == v));
        }
        for v in [
            0xB4,
            LEGACY_PROOF_VERSIONS[0],
            LEGACY_PROOF_VERSIONS[1],
            0xB8,
        ] {
            assert!(matches!(
                decode_proof_as(&f.bytes, v),
                Err(WireError::Version(x)) if x == PROOF_VERSION
            ));
        }
    }

    /// The smallest table the statement allows (`MIN_TABLE_HEIGHT` rows) gives the shortest
    /// trees, the last FRI round's included: p3 keeps a cap of 16 digests in each.
    #[test]
    fn p3_accepts_cap_height_4_on_the_shortest_tree() {
        let f = fixture();
        assert_eq!(f.heights, [crate::config::MIN_TABLE_HEIGHT; 2]);
        let p = decode_proof(&f.bytes).unwrap();
        let c = &p.commitments;
        let fri = &p.opening_proof.1.commit_phase_commits;
        let caps = [
            Some(&c.main),
            c.permutation.as_ref(),
            Some(&c.quotient_chunks),
        ];
        let caps: Vec<_> = caps
            .into_iter()
            .chain([c.random.as_ref()])
            .flatten()
            .collect();
        assert!(
            caps.len() >= 3 && !fri.is_empty(),
            "{} {}",
            caps.len(),
            fri.len()
        );
        for cap in caps.into_iter().chain(fri) {
            assert_eq!(cap.num_roots(), 16);
        }
        assert!(matches!(f.check(&f.bytes), Ok(Ok(()))));
    }

    /// Each commitment, of the batch and of every FRI round, as a cap of 1, 8 or 32 digests is
    /// refused by both decoders before verification; a proof labelled legacy, whose caps must
    /// be one digest (`0xB5`) or 32 (`0xB6`), is refused for its caps of 16.
    #[test]
    fn a_commitment_that_is_not_a_16_digest_cap_is_refused() {
        type Edit = fn(&mut BatchProof<Config>, Commitment<Config>);
        let f = fixture();
        let honest = decode_proof(&f.bytes).unwrap();
        let rounds = honest.opening_proof.1.commit_phase_commits.len();
        let mut edits: Vec<Edit> = vec![
            |p, c| p.commitments.main = c,
            |p, c| p.commitments.quotient_chunks = c,
            |p, c| p.commitments.random = Some(c),
            |p, c| p.commitments.permutation = Some(c),
        ];
        edits.extend((0..rounds).map(|k| -> Edit {
            match k {
                0 => |p, c| p.opening_proof.1.commit_phase_commits[0] = c,
                1 => |p, c| p.opening_proof.1.commit_phase_commits[1] = c,
                _ => |p, c| *p.opening_proof.1.commit_phase_commits.last_mut().unwrap() = c,
            }
        }));
        for (i, edit) in edits.iter().enumerate() {
            for n in [1, 8, 32] {
                let mut p = decode_proof(&f.bytes).unwrap();
                edit(&mut p, Commitment::<Config>::new(vec![[7u8; 32]; n]));
                let bytes = encode_proof(&p).unwrap();
                let res = decode_proof(&bytes).err();
                assert!(
                    matches!(res, Some(WireError::Cap(x)) if x == n),
                    "{i}/{n}: {res:?}"
                );
                let res = decode_proof_for(&bytes, f.airs.len(), PROOF_VERSION).err();
                assert!(
                    matches!(res, Some(WireError::Cap(x)) if x == n),
                    "{i}/{n}: {res:?}"
                );
                f.assert_rejected(&bytes, &format!("edit {i} at {n} digests"));
            }
        }
        for v in LEGACY_PROOF_VERSIONS {
            let mut legacy = f.bytes.clone();
            legacy[0] = v;
            let res = decode_proof_as(&legacy, v).err();
            assert!(matches!(res, Some(WireError::Cap(16))), "{v:#x}: {res:?}");
            let res = decode_proof_for(&legacy, f.airs.len(), v).err();
            assert!(matches!(res, Some(WireError::Cap(16))), "{v:#x}: {res:?}");
        }
    }

    #[test]
    fn single_byte_mutations_are_rejected_without_panic() {
        let f = fixture();
        let mut rng = StdRng::seed_from_u64(0x5eed_0001);
        for i in 0..1000 {
            let mut bytes = f.bytes.clone();
            let pos = rng.random_range(0..bytes.len());
            bytes[pos] ^= rng.random_range(1..=255u8);
            f.assert_rejected(&bytes, &format!("mutation {i} at {pos}"));
        }
    }

    #[test]
    fn random_buffers_are_rejected_without_panic() {
        let f = fixture();
        let mut rng = StdRng::seed_from_u64(0x5eed_0002);
        for i in 0..100 {
            let len = rng.random_range(0..2 * f.bytes.len());
            let mut bytes = vec![0u8; len];
            rng.fill_bytes(&mut bytes);
            if let Some(b) = bytes.first_mut().filter(|_| i % 2 == 0) {
                *b = PROOF_VERSION;
            }
            f.assert_rejected(&bytes, &format!("buffer {i}"));
        }
    }
}
