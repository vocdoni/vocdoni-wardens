//! Soundness bits of a chunk under relation v1's profile (`TALLY_PROFILE`) or v2's
//! (`TALLY_V2_PROFILE`), from the ballot circuit's shared `circuit::security`, and the bound of a
//! whole v2 tally.

use circuit::config::Profile;
use circuit::security::{conjectured_terms, times, union_bits};

use crate::chunk::{Statement, TALLY_BATCH_POW_BITS};
use crate::native::ChunkEnd;
use crate::table::TallyTable;

/// Conjectured and proven list-decoding bits and their binding terms.
#[derive(Clone, Copy, Debug)]
pub struct Bits {
    pub conjectured: f64,
    pub proven: f64,
    pub conjectured_binding: &'static str,
    pub proven_binding: &'static str,
}

impl core::fmt::Display for Bits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "conjectured {:.2} (binding {}), proven {:.2} (binding {})",
            self.conjectured, self.conjectured_binding, self.proven, self.proven_binding
        )
    }
}

pub fn bits(st: &Statement) -> Bits {
    bits_with(st, TALLY_BATCH_POW_BITS)
}

/// `bits` with another batch PoW.
pub fn bits_with(st: &Statement, batch_pow_bits: usize) -> Bits {
    bits_of(&st.tables, &st.heights, batch_pow_bits)
}

/// The bits of any chunk's tables, relation v1 or v2, with batch PoW `batch_pow_bits`.
pub fn bits_of(tables: &[TallyTable], heights: &[usize], batch_pow_bits: usize) -> Bits {
    profile_bits(tables, heights, &Profile::with_batch_pow(batch_pow_bits))
}

/// The bits of any chunk's tables under `profile`.
pub fn profile_bits(tables: &[TallyTable], heights: &[usize], profile: &Profile) -> Bits {
    let i = circuit::security::instance(tables, heights);
    let (conjectured, proven, conjectured_binding, proven_binding, _) =
        circuit::security::bounds_with(profile, &i);
    Bits {
        conjectured,
        proven,
        conjectured_binding,
        proven_binding,
    }
}

/// A chunk's error in bits under `profile`: the union of its conjectured terms.
pub fn chunk_bits(tables: &[TallyTable], heights: &[usize], profile: &Profile) -> f64 {
    let i = circuit::security::instance(tables, heights);
    union_bits(conjectured_terms(profile, &i).into_iter().map(|t| t.1))
}

/// Collision resistance of the SHAKE256 boundary commitments `C_k` and of the context `T`.
pub const BINDING_BITS: f64 = 128.0;

/// The bits of a v2 tally of `chunks` chunks with `lanes` lanes (README §Soundness): every chunk
/// charged as the weakest full chunk shape, all terms summed, plus `BINDING_BITS`.
pub fn composed_security_bits(lanes: usize, chunks: usize) -> f64 {
    let weakest = v2_full_chunks(lanes)
        .iter()
        .map(|(_, st)| st.chunk_bits())
        .fold(f64::INFINITY, f64::min);
    union_bits([times(chunks, weakest), BINDING_BITS])
}

/// The full v2 chunk shapes: a middle chunk of consecutive entries, the sparsest one (an entry a
/// block), the first chunk, and a zero chunk filling the budget.
pub fn v2_full_chunks(lanes: usize) -> Vec<(&'static str, crate::v2::chunk::Statement)> {
    use crate::native::BallotPublic;
    use crate::v2::chunk::{CHUNK_BUDGET, FULL_CHUNK_ENTRIES, Statement};
    use crate::v2::native::{ChunkPublic, Item};

    let b = BallotPublic {
        ctx: [1; 32],
        e: vec![5; lanes],
        h: [2; 32],
    };
    let log = |positions: Vec<u32>| -> Vec<Item> {
        (positions.into_iter())
            .map(|pos| Item::Log {
                pos,
                ballot: b.clone(),
                flag: 7,
            })
            .collect()
    };
    let chunk = |k: u32, items: Vec<Item>, end: ChunkEnd| ChunkPublic {
        warden: 1,
        lanes,
        t: [3; 32],
        hf: [4; 32],
        k,
        chunks: 3,
        items,
        c_in: (k > 0).then_some([5; 32]),
        end,
    };
    let dense: Vec<u32> = (0..FULL_CHUNK_ENTRIES as u32).collect();
    let sparse: Vec<u32> = (0..(CHUNK_BUDGET / 2) as u32).map(|k| 8 * k).collect();
    let zeros = vec![Item::Zero(b.clone()); CHUNK_BUDGET];
    let shapes = [
        (
            "dense",
            chunk(1, log(dense.clone()), ChunkEnd::Commit([6; 32])),
        ),
        ("sparse", chunk(1, log(sparse), ChunkEnd::Commit([6; 32]))),
        ("first", chunk(0, log(dense), ChunkEnd::Commit([6; 32]))),
        ("zero", chunk(2, zeros, ChunkEnd::Reveal(vec![0; lanes]))),
    ];
    (shapes.into_iter())
        .map(|(what, c)| {
            (
                what,
                Statement::new(&c, CHUNK_BUDGET).expect("a full chunk"),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunk::{CHUNK_CAPACITY, CHUNK_LOG_HEIGHT, capacity};
    use crate::native::{BallotPublic, ChunkEnd, ChunkPublic};

    /// A middle chunk (both ends committed) of `n` placeholder entries.
    fn middle(n: usize) -> Statement {
        let b = BallotPublic {
            ctx: [1; 32],
            e: vec![5, 6],
            h: [2; 32],
        };
        let p = ChunkPublic {
            warden: 1,
            lanes: 2,
            t: [3; 32],
            k: 1,
            chunks: 3,
            ballots: vec![b; n],
            c_in: Some([4; 32]),
            end: ChunkEnd::Commit([5; 32]),
        };
        Statement::new(&p, n).unwrap()
    }

    /// A full chunk fills `2^14` T_keccak rows exactly, keeps 100 conjectured bits under the tally
    /// profile, and loses them with one batch PoW bit fewer.
    #[test]
    fn chunk_capacity_keeps_100_bits() {
        assert_eq!(CHUNK_CAPACITY, 680);
        let full = middle(CHUNK_CAPACITY);
        assert_eq!(full.heights, [1024, 1 << CHUNK_LOG_HEIGHT]);
        assert_eq!(
            middle(CHUNK_CAPACITY + 1).heights[1],
            1 << (CHUNK_LOG_HEIGHT + 1)
        );
        let b = bits(&full);
        let fewer = bits_with(&full, TALLY_BATCH_POW_BITS - 1);
        eprintln!(
            "{} c={CHUNK_CAPACITY}, batch PoW {TALLY_BATCH_POW_BITS}: {b}; one bit fewer: {:.2}",
            circuit::config::PROFILE,
            fewer.conjectured
        );
        assert!(b.conjectured >= 100.0, "{b}");
        assert!(fewer.conjectured < 100.0, "{fewer}");
        // Smaller chunks are shorter traces, so at least as sound.
        for h in 7..CHUNK_LOG_HEIGHT {
            assert!(
                bits(&middle(capacity(h))).conjectured >= b.conjectured,
                "2^{h}"
            );
        }
    }
}
