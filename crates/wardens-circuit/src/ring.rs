//! Native side of the lattice statement (STATEMENT.md §R-NTT, §R-COM): the staged view of the
//! NTT the AIR proves, its stage maps and the lane functional. The transform's roots, the matrix
//! and the commitment are `wardens_crypto::lattice`'s, so the proof checks what the wardens check.

use p3_field::PrimeCharacteristicRing;
use wardens_crypto::Fp;
use wardens_crypto::lattice::{D, Matrix, Poly, RANK, ZETAS, intt};

use crate::config::Val;

/// NTT stages in the AIR: T_ntt holds the input and the output of the first as columns and sends
/// the last as linear expressions of its input.
pub const STAGES: usize = 2;
/// `log2` of the chunk width: T_prod has one row per warden and `CHUNK` NTT positions.
pub const CHUNK_LOG: usize = 4;
pub const CHUNK: usize = 1 << CHUNK_LOG;
/// T_prod rows per warden.
pub const CHUNKS: usize = D >> CHUNK_LOG;
/// LogUp packing budget of T_ntt: its 256 range lookups share aux columns.
pub const PACK: usize = 4;
const LOG_D: usize = D.trailing_zeros() as usize;

/// `x` as a circuit field element (both hold the canonical value).
pub fn val(x: Fp) -> Val {
    Val::from_u64(x.value())
}

/// A coefficient of `r` in `F_p`, through the wardens' branch-free signed lift.
pub fn lift(x: i8) -> Val {
    val(Fp::from_signed(i64::from(x)))
}

/// `log_d` butterfly layers cut into `stages` consecutive groups, larger first.
pub fn stage_cuts(log_d: usize, stages: usize) -> Vec<(usize, usize)> {
    let mut at = 0;
    (0..stages)
        .map(|s| {
            let len = (log_d - at).div_ceil(stages - s);
            at += len;
            (at - len, at)
        })
        .collect()
}

/// Linear map of one NTT stage: output `x` is `Σ c·input[y]` over `map[x]`.
pub type StageMap = Vec<Vec<(u32, Val)>>;

/// The wardens' negacyclic NTT (`wardens_crypto::lattice::ntt`, roots `ZETAS`) with its eight
/// butterfly layers cut into stages.
#[derive(Clone, Debug)]
pub struct Ntt {
    zetas: Vec<Val>,
    stages: Vec<(usize, usize)>,
}

impl Ntt {
    pub fn new(stages: usize) -> Self {
        Self {
            zetas: ZETAS.iter().copied().map(val).collect(),
            stages: stage_cuts(LOG_D, stages),
        }
    }

    fn layer(&self, a: &mut [Val], l: usize) {
        let len = D >> (l + 1);
        for blk in 0..1 << l {
            let z = self.zetas[(1 << l) + blk];
            let start = 2 * len * blk;
            for j in start..start + len {
                let t = z * a[j + len];
                a[j + len] = a[j] - t;
                a[j] += t;
            }
        }
    }

    pub fn forward(&self, a: &mut [Val]) {
        for l in 0..LOG_D {
            self.layer(a, l);
        }
    }

    /// The values after each stage; the last is the transform.
    pub fn forward_stages(&self, a: &[Val]) -> Vec<Vec<Val>> {
        let mut cur = a.to_vec();
        (self.stages.iter())
            .map(|&(lo, hi)| {
                for l in lo..hi {
                    self.layer(&mut cur, l);
                }
                cur.clone()
            })
            .collect()
    }

    /// Butterfly layers of the last stage; its blocks are `2^last_layers` positions.
    pub fn last_layers(&self) -> usize {
        self.stages.last().map_or(0, |&(lo, hi)| hi - lo)
    }

    /// Each stage as a sparse map from its input to its output (`2^layers` terms per output).
    pub fn stage_maps(&self) -> Vec<StageMap> {
        (self.stages.iter())
            .map(|&(lo, hi)| {
                let mut st: StageMap = (0..D).map(|x| vec![(x as u32, Val::ONE)]).collect();
                for l in lo..hi {
                    let len = D >> (l + 1);
                    for blk in 0..1 << l {
                        let z = self.zetas[(1 << l) + blk];
                        let start = 2 * len * blk;
                        for j in start..start + len {
                            let u = core::mem::take(&mut st[j]);
                            let t: Vec<(u32, Val)> =
                                st[j + len].iter().map(|&(y, c)| (y, c * z)).collect();
                            st[j] = u.iter().copied().chain(t.iter().copied()).collect();
                            st[j + len] = u
                                .into_iter()
                                .chain(t.into_iter().map(|(y, c)| (y, -c)))
                                .collect();
                        }
                    }
                }
                st
            })
            .collect()
    }
}

/// `Vinv[l][e]`, `l < lanes`: coefficient `l` of a ring element is `Σ_e Vinv[l][e]·x̂[e]`
/// (rows of the wardens' inverse NTT).
pub fn inverse_rows(lanes: usize) -> Vec<Vec<Val>> {
    let mut rows = vec![Val::zero_vec(D); lanes];
    for e in 0..D {
        let mut unit: Poly = [Fp::ZERO; D];
        unit[e] = Fp::ONE;
        intt(&mut unit);
        for (row, x) in rows.iter_mut().zip(unit) {
            row[e] = val(x);
        }
    }
    rows
}

/// `Â[k][j][e]` of the election's matrix.
pub fn b0_hat(m: &Matrix, k: usize, j: usize, e: usize) -> Val {
    val(m.a_hat()[k * RANK + j][e])
}

/// `b̂[j][e]` of the election's matrix.
pub fn b_hat(m: &Matrix, j: usize, e: usize) -> Val {
    val(m.b_hat()[j][e])
}
