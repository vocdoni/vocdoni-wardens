//! Known-answer checks of the lattice module against `kat_vectors.rs`, which
//! `scripts/lattice_ref.py` generates from an independent reference (AC7).
use super::kat_vectors::{
    KAT_AGGREGATE, KAT_CDT, KAT_COMMIT, KAT_MATRIX, KAT_MATRIX_COUNTER, KAT_MATRIX_SEED, KAT_NTT,
    KAT_R, KAT_R_HEAD, KAT_SEED, KAT_ZETAS,
};
use super::{
    CDT, D, Matrix, OpeningSum, ZETAS, check as check_opening, commit, expand_r, kat_digest,
    matrix_seed, ntt,
};
use crate::field::Fp;
use crate::hash::lattice_seed;
use crate::kem::SharedKey;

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
    let cdt: Vec<u8> = CDT.iter().flatten().flat_map(|l| l.to_le_bytes()).collect();
    if kat_digest(&cdt) != KAT_CDT {
        return Err("KAT_CDT");
    }
    let key = SharedKey::from_bytes([0x33; 32]);
    if *lattice_seed(&key, &[0x44; 32], 3) != KAT_SEED {
        return Err("KAT_SEED");
    }
    let r = expand_r(&[0x22; 32]);
    let r_bytes: Vec<u8> = r.iter().map(|x| x.to_le_bytes()[0]).collect();
    if kat_digest(&r_bytes) != KAT_R {
        return Err("KAT_R");
    }
    if r.get(..16) != Some(&KAT_R_HEAD[..]) {
        return Err("KAT_R_HEAD");
    }
    let mut sum = OpeningSum::new(3);
    for (seed, s) in [([0x22; 32], [1, 2, 3]), ([0x23; 32], [4, 5, 6])] {
        let s = s.map(Fp::from_u64_reduced);
        let c = commit(&m, &s, &expand_r(&seed)).map_err(|_| "KAT_COMMIT")?;
        if seed == [0x22; 32] {
            let mut bytes = Vec::new();
            c.write(&mut bytes);
            if kat_digest(&bytes) != KAT_COMMIT {
                return Err("KAT_COMMIT");
            }
        }
        let o = check_opening(&m, &seed, &c).ok_or("KAT_AGGREGATE")?;
        sum.add(&o).map_err(|_| "KAT_AGGREGATE")?;
    }
    let mut agg: Vec<u8> = sum.s().iter().flat_map(|x| x.to_le_bytes()).collect();
    agg.extend(sum.encode_r().map_err(|_| "KAT_AGGREGATE")?);
    if kat_digest(&agg) != KAT_AGGREGATE {
        return Err("KAT_AGGREGATE");
    }
    Ok(())
}
