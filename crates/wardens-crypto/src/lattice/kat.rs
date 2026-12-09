//! Known-answer checks of the lattice module against `kat_vectors.rs`, which
//! `scripts/lattice_ref.py` generates from an independent reference (AC7).
use super::kat_vectors::{KAT_MATRIX, KAT_MATRIX_COUNTER, KAT_MATRIX_SEED, KAT_NTT, KAT_ZETAS};
use super::{D, Matrix, ZETAS, kat_digest, matrix_seed, ntt};
use crate::field::Fp;

/// Election id of the matrix vectors.
const KAT_ELECTION: [u8; 32] = [0x11; 32];

fn digest_of<'a>(polys: impl IntoIterator<Item = &'a [Fp; D]>) -> [u8; 32] {
    let bytes: Vec<u8> = polys
        .into_iter()
        .flatten()
        .flat_map(|x| x.to_le_bytes())
        .collect();
    kat_digest(&bytes)
}

/// Recomputes every vector; the error names the first that differs.
pub fn check() -> Result<(), &'static str> {
    if digest_of([&ZETAS]) != KAT_ZETAS {
        return Err("KAT_ZETAS");
    }
    // x_i = i − 128.
    let mut x: [Fp; D] = core::array::from_fn(|i| Fp::from_signed(i as i64 - 128));
    ntt(&mut x);
    if digest_of([&x]) != KAT_NTT {
        return Err("KAT_NTT");
    }
    if matrix_seed(&KAT_ELECTION, 0) != KAT_MATRIX_SEED {
        return Err("KAT_MATRIX_SEED");
    }
    let m = Matrix::for_election(&KAT_ELECTION).map_err(|_| "KAT_MATRIX_COUNTER")?;
    if m.counter() != KAT_MATRIX_COUNTER {
        return Err("KAT_MATRIX_COUNTER");
    }
    if digest_of(m.a_hat().iter().chain(m.b_hat())) != KAT_MATRIX {
        return Err("KAT_MATRIX");
    }
    Ok(())
}
