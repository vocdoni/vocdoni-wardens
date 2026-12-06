//! Soundness bits of a chunk under the tally profile (the build's FRI profile with
//! `TALLY_BATCH_POW_BITS`), from the ballot circuit's shared `circuit::security`.

use circuit::config::fri_parameters_with;

use crate::chunk::{Statement, TALLY_BATCH_POW_BITS};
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

/// The bits of any chunk's tables, relation v1 or v2.
pub fn bits_of(tables: &[TallyTable], heights: &[usize], batch_pow_bits: usize) -> Bits {
    let fri = fri_parameters_with((), batch_pow_bits);
    let i = circuit::security::instance(tables, heights);
    let (conjectured, proven, conjectured_binding, proven_binding, _) =
        circuit::security::bounds(&fri.security_regime(), &fri.grinding_sites(), &i);
    Bits {
        conjectured,
        proven,
        conjectured_binding,
        proven_binding,
    }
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
