//! T_prod (STATEMENT.md §R-COM, §R-SHARE, §R-W): row `i·C + c` receives chunk `c` of `r̂_{i,j}`
//! for every `j < m` and checks warden `i`'s `t0` on those positions; it accumulates the lane
//! functional over the chunks and checks `t1 = share + coeff(⟨b, r⟩)` on the warden's last chunk.

use std::sync::Arc;

use p3_air::{AirBuilder, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_ballot::layout::Layout;
use wardens_ballot::public::{PV_T0, num_public_values, pv_t1, pv_weight};
use wardens_crypto::Fp;
use wardens_crypto::lattice::{D, Matrix, RANK, ROWS};
use zeroize::Zeroizing;

use super::height;
use crate::blind::RING_MAIN;
use crate::bus::{BALLOT_OUT_BUS, TAG_BALLOT, TAG_XFER, XFER_BUS};
use crate::config::Val;
use crate::groups;
use crate::ring::{b_hat, b0_hat, inverse_rows, val};

pub const PROD_RECV: &str = "PROD-RECV";
pub const PROD_T0: &str = "PROD-T0";
pub const PROD_ACC: &str = "PROD-ACC";
pub const PROD_T1: &str = "PROD-T1";
pub const PROD_CARRY: &str = "PROD-CARRY";
pub const PROD_BALLOT: &str = "PROD-BALLOT";
pub const PROD_W: &str = "PROD-W";

struct ProdConsts {
    matrix: Arc<Matrix>,
    /// `wb[l][j][e] = Vinv[l][e]·b̂_j[e]`: `coeff_l(⟨b, r⟩) = Σ_{j,e} wb·r̂_j[e]`.
    wb: Vec<Val>,
    /// [`ProdAir::periodic`], built once: the prover and verifier read it several times a proof.
    periodic: Vec<Vec<Val>>,
}

#[derive(Clone)]
pub struct ProdAir {
    pub nu: usize,
    pub theta: usize,
    pub lanes: usize,
    /// NTT positions per row and rows per warden.
    pub chunk: usize,
    pub chunks: usize,
    consts: Arc<ProdConsts>,
}

impl core::fmt::Debug for ProdAir {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProdAir")
            .field("nu", &self.nu)
            .field("theta", &self.theta)
            .field("lanes", &self.lanes)
            .field("chunk", &self.chunk)
            .finish()
    }
}

/// Main column offsets of T_prod. `acc1..width` are the columns read on the next row.
#[derive(Clone, Debug)]
pub struct ProdLayout {
    pub acc1: usize,
    pub a: usize,
    pub weight: usize,
    pub width: usize,
    theta: usize,
    chunk: usize,
}

impl ProdLayout {
    /// `R[j][t]`: position `c·w + t` of `r̂_{i,j}`.
    pub fn r(&self, j: usize, t: usize) -> usize {
        j * self.chunk + t
    }

    /// `a[l][k]`: coefficient `k` of lane `l`'s Shamir polynomial.
    pub fn a(&self, l: usize, k: usize) -> usize {
        self.a + l * self.theta + k
    }
}

fn wb_at(wb: &[Val], l: usize, j: usize, e: usize) -> Val {
    wb[(l * RANK + j) * D + e]
}

/// Periodic, period `C`: `csel_c` (`C`), `Â[k][j][c·w + t]` (`n·m·w`) and
/// `wb[l][j][c·w + t]` (`L·m·w`).
fn periodic_columns(mat: &Matrix, wb: &[Val], lanes: usize, l: Layout) -> Vec<Vec<Val>> {
    let (w, chunks) = (l.chunk(), l.chunks());
    let mut cols: Vec<Vec<Val>> = Vec::with_capacity(chunks + (ROWS + lanes) * RANK * w);
    for c in 0..chunks {
        cols.push((0..chunks).map(|x| Val::from_bool(x == c)).collect());
    }
    for k in 0..ROWS {
        for j in 0..RANK {
            for t in 0..w {
                cols.push((0..chunks).map(|c| b0_hat(mat, k, j, c * w + t)).collect());
            }
        }
    }
    for ln in 0..lanes {
        for j in 0..RANK {
            for t in 0..w {
                cols.push((0..chunks).map(|c| wb_at(wb, ln, j, c * w + t)).collect());
            }
        }
    }
    cols
}

impl ProdAir {
    pub fn new(nu: usize, theta: usize, lanes: usize, matrix: Arc<Matrix>, l: Layout) -> Self {
        let vinv = inverse_rows(lanes);
        let mut wb = Val::zero_vec(lanes * RANK * D);
        for (l, row) in vinv.iter().enumerate() {
            for j in 0..RANK {
                for (e, &v) in row.iter().enumerate() {
                    wb[(l * RANK + j) * D + e] = v * b_hat(&matrix, j, e);
                }
            }
        }
        let periodic = periodic_columns(&matrix, &wb, lanes, l);
        Self {
            nu,
            theta,
            lanes,
            chunk: l.chunk(),
            chunks: l.chunks(),
            consts: Arc::new(ProdConsts {
                matrix,
                wb,
                periodic,
            }),
        }
    }

    pub fn matrix(&self) -> &Matrix {
        &self.consts.matrix
    }

    /// The lane functional at NTT position `e` of polynomial `j`.
    pub fn wb(&self, l: usize, j: usize, e: usize) -> Val {
        wb_at(&self.consts.wb, l, j, e)
    }

    /// Rows holding a chunk of a warden.
    pub fn used(&self) -> usize {
        self.nu * self.chunks
    }

    pub fn height(&self) -> usize {
        height(self.used())
    }

    pub fn layout(&self) -> ProdLayout {
        let acc1 = RANK * self.chunk;
        let a = acc1 + self.lanes;
        let weight = a + self.lanes * self.theta;
        ProdLayout {
            acc1,
            a,
            weight,
            width: weight + 1,
            theta: self.theta,
            chunk: self.chunk,
        }
    }

    pub fn num_public_values(&self) -> usize {
        num_public_values(self.nu, self.lanes)
    }

    /// Preprocessed: `wsel_i` (`ν`, 1 on warden `i`'s rows), `widx` (`i`), `active`,
    /// `ballot_row`, `cidx` (the chunk `c`; the LogUp trace builder reads no periodic column).
    pub fn pre_width(&self) -> usize {
        self.nu + 4
    }

    pub(crate) fn preprocessed(&self) -> RowMajorMatrix<Val> {
        let w = self.pre_width();
        let mut m = RowMajorMatrix::new(Val::zero_vec(self.height() * w), w);
        for (r, row) in m.values.chunks_exact_mut(w).enumerate() {
            let i = r / self.chunks;
            if i < self.nu {
                row[i] = Val::ONE;
                row[self.nu] = Val::from_usize(i);
                row[self.nu + 1] = Val::ONE;
            }
            row[self.nu + 2] = Val::from_bool(r == 0);
            row[self.nu + 3] = Val::from_usize(r % self.chunks);
        }
        m
    }

    /// The count of [`periodic_columns`].
    pub fn num_periodic(&self) -> usize {
        self.chunks + (ROWS + self.lanes) * RANK * self.chunk
    }

    pub(crate) fn periodic(&self) -> &[Vec<Val>] {
        &self.consts.periodic
    }

    pub(crate) fn eval<AB: InteractionBuilder<F = Val>>(&self, b: &mut AB) {
        let l = self.layout();
        let (nu, lanes, theta) = (self.nu, self.lanes, self.theta);
        let (w, chunks) = (self.chunk, self.chunks);
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let per: Vec<AB::PeriodicVar> = b.periodic_values().to_vec();
        let pv: Vec<AB::PublicVar> = b.public_values().to_vec();
        if local.len() < l.width
            || next.len() < l.width
            || pre.len() < self.pre_width()
            || per.len() < self.num_periodic()
            || pv.len() < self.num_public_values()
        {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let (widx, active, ballot_row, cidx) = (pre[nu], pre[nu + 1], pre[nu + 2], pre[nu + 3]);
        let csel = |c: usize| -> AB::Expr { per[c].into() };
        let a_hat = |k: usize, j: usize, t: usize| per[chunks + (k * RANK + j) * w + t];
        let wbp =
            |ln: usize, j: usize, t: usize| per[chunks + (ROWS * RANK + ln * RANK + j) * w + t];
        let lastc = csel(chunks - 1);
        let cont = AB::Expr::ONE - lastc.clone();
        if groups::on(PROD_RECV) {
            for j in 0..RANK {
                let poly = widx.into() * Val::from_usize(RANK) + AB::Expr::from_usize(j);
                let fields: Vec<AB::Expr> = [AB::Expr::from_u32(TAG_XFER) + cidx.into(), poly]
                    .into_iter()
                    .chain((0..w).map(|t| local[l.r(j, t)].into()))
                    .collect();
                b.push_interaction(XFER_BUS, fields, -Count::bounded(active.into(), 1));
            }
        }
        // `t0̂_i[k][c·w + t] = Σ_j Â[k][j][c·w + t]·r̂_{i,j}[c·w + t]`, each public value once.
        if groups::on(PROD_T0) {
            for k in 0..ROWS {
                for t in 0..w {
                    let y: AB::Expr = (0..RANK)
                        .map(|j| a_hat(k, j, t).into() * local[l.r(j, t)].into())
                        .sum();
                    let public: AB::Expr = (0..nu)
                        .map(|i| {
                            let at = PV_T0 + (i * ROWS + k) * D + t;
                            let v: AB::Expr =
                                (0..chunks).map(|c| csel(c) * pv[at + c * w].into()).sum();
                            pre[i].into() * v
                        })
                        .sum();
                    b.assert_zero(y - public);
                }
            }
        }
        if groups::on(PROD_ACC) {
            let mut first = b.when_first_row();
            for &v in &local[l.acc1..l.a] {
                first.assert_zero(v);
            }
        }
        // `i^k` on warden `i`'s last chunk row, zero elsewhere.
        let ipow: Vec<AB::Expr> = (0..theta)
            .map(|k| {
                let x: AB::Expr = (0..nu)
                    .map(|i| pre[i].into() * Val::from_u64(i as u64 + 1).exp_u64(k as u64))
                    .sum();
                x * lastc.clone()
            })
            .collect();
        let t1 = pv_t1(nu);
        for lane in 0..lanes {
            let at = l.acc1 + lane;
            let inner: AB::Expr = (0..RANK)
                .flat_map(|j| (0..w).map(move |t| (j, t)))
                .map(|(j, t)| wbp(lane, j, t).into() * local[l.r(j, t)].into())
                .sum();
            let z = local[at].into() + inner;
            if groups::on(PROD_ACC) {
                b.when_transition()
                    .assert_zero(next[at].into() - cont.clone() * z.clone());
            }
            if groups::on(PROD_T1) {
                let share: AB::Expr = (0..theta)
                    .map(|k| local[l.a(lane, k)].into() * ipow[k].clone())
                    .sum();
                let public: AB::Expr = (0..nu)
                    .map(|i| pre[i].into() * pv[t1 + i * lanes + lane].into())
                    .sum();
                b.assert_zero(lastc.clone() * (z - public) + share);
            }
        }
        if groups::on(PROD_CARRY) {
            let mut tr = b.when_transition();
            for c in l.a..l.width {
                tr.assert_eq(next[c], local[c]);
            }
        }
        if groups::on(PROD_BALLOT) {
            let fields: Vec<AB::Expr> = [AB::Expr::from_u32(TAG_BALLOT), local[l.weight].into()]
                .into_iter()
                .chain((0..lanes).map(|lane| local[l.a(lane, 0)].into()))
                .collect();
            b.push_interaction(
                BALLOT_OUT_BUS,
                fields,
                -Count::bounded(ballot_row.into(), 1),
            );
        }
        if groups::on(PROD_W) {
            let public: AB::Expr = pv[pv_weight(nu, lanes)].into();
            b.when(ballot_row).assert_eq(local[l.weight], public);
        }
    }
}

/// T_prod's trace (zero ring columns) from the transform of every polynomial, `hats[i·m + j]`,
/// the Shamir coefficients `coeffs[l][k]` and the weight, without checks.
pub fn prod_trace(
    air: &ProdAir,
    hats: &[Vec<Val>],
    coeffs: &[Zeroizing<Vec<Fp>>],
    weight: u64,
) -> RowMajorMatrix<Val> {
    let l = air.layout();
    let width = l.width + RING_MAIN;
    let mut tr = RowMajorMatrix::new(Val::zero_vec(air.height() * width), width);
    let (w, chunks) = (air.chunk, air.chunks);
    let mut acc1 = Val::zero_vec(air.lanes);
    for (row, cells) in tr.values.chunks_exact_mut(width).enumerate() {
        let (i, c) = (row / chunks, row % chunks);
        if i < air.nu {
            for j in 0..RANK {
                if let Some(hat) = hats.get(i * RANK + j) {
                    cells[l.r(j, 0)..][..w].copy_from_slice(&hat[c * w..][..w]);
                }
            }
        }
        cells[l.acc1..l.a].copy_from_slice(&acc1);
        for (lane, cf) in coeffs.iter().enumerate().take(air.lanes) {
            for (k, &x) in cf.iter().enumerate().take(air.theta) {
                cells[l.a(lane, k)] = val(x);
            }
        }
        cells[l.weight] = Val::from_u64(weight);
        if c + 1 == chunks {
            acc1.fill(Val::ZERO);
        } else {
            for (lane, acc) in acc1.iter_mut().enumerate() {
                for j in 0..RANK {
                    *acc += (0..w)
                        .map(|t| air.wb(lane, j, c * w + t) * cells[l.r(j, t)])
                        .sum::<Val>();
                }
            }
        }
    }
    acc1.fill(Val::ZERO);
    tr
}
