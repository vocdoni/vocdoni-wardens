//! T_ntt (STATEMENT.md §R-NTT, §R-RANGE): row `i·m + j` holds `r_{i,j}` and the output of the
//! first NTT stage; it sends the transform, the last stage applied as expressions, to T_prod in
//! chunks, and every coefficient of `r` to the range table.

use std::sync::Arc;

use p3_air::WindowAccess;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use wardens_ballot::layout::Layout;
use wardens_crypto::lattice::{D, RANK};

use super::height;
use crate::blind::RING_MAIN;
use crate::bus::{RANGE_BUS, TAG_XFER, XFER_BUS};
use crate::config::Val;
use crate::groups;
use crate::ring::{Ntt, StageMap};

pub const NTT_STAGE: &str = "NTT-STAGE";
pub const NTT_RANGE: &str = "NTT-RANGE";
pub const NTT_SEND: &str = "NTT-SEND";
/// Own preprocessed columns: `active` (rows `< ν·m`), `poly` (the row index).
pub const NTT_PRE_WIDTH: usize = 2;

struct NttConsts {
    ntt: Ntt,
    maps: Vec<StageMap>,
}

#[derive(Clone)]
pub struct NttAir {
    pub nu: usize,
    layout: Layout,
    consts: Arc<NttConsts>,
}

impl core::fmt::Debug for NttAir {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        (f.debug_struct("NttAir").field("nu", &self.nu))
            .field("layout", &self.layout)
            .finish()
    }
}

impl NttAir {
    pub fn new(nu: usize, layout: Layout) -> Self {
        let ntt = Ntt::new(layout.stages);
        let maps = ntt.stage_maps();
        Self {
            nu,
            layout,
            consts: Arc::new(NttConsts { ntt, maps }),
        }
    }

    pub fn layout(&self) -> Layout {
        self.layout
    }

    pub fn ntt(&self) -> &Ntt {
        &self.consts.ntt
    }

    pub fn maps(&self) -> &[StageMap] {
        &self.consts.maps
    }

    /// Rows holding a polynomial of `r`.
    pub fn used(&self) -> usize {
        self.nu * RANK
    }

    pub fn height(&self) -> usize {
        height(self.used())
    }

    /// `r` and the output of every stage but the last: `stages·d` columns.
    pub fn width(&self) -> usize {
        self.layout.stages * D
    }

    pub(crate) fn preprocessed(&self) -> RowMajorMatrix<Val> {
        let used = self.used();
        let values = (0..self.height())
            .flat_map(|r| [Val::from_bool(r < used), Val::from_usize(r)])
            .collect();
        RowMajorMatrix::new(values, NTT_PRE_WIDTH)
    }

    pub(crate) fn eval<AB: InteractionBuilder<F = Val>>(&self, b: &mut AB) {
        let local: Vec<AB::Var> = b.main().current_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let maps = &self.consts.maps;
        let (stages, chunk) = (self.layout.stages, self.layout.chunk());
        if local.len() < self.width() || pre.len() < NTT_PRE_WIDTH || maps.len() != stages {
            // Unreachable: every builder sizes the windows from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let lin = |base: usize, terms: &[(u32, Val)]| -> AB::Expr {
            (terms.iter())
                .map(|&(y, c)| local[base + y as usize].into() * c)
                .sum()
        };
        // Stage `s` reads block `s` (block 0 is `r`) and, but for the last, writes block `s + 1`.
        if groups::on(NTT_STAGE) {
            for s in 0..stages - 1 {
                for (x, terms) in maps[s].iter().enumerate() {
                    let out: AB::Expr = local[(s + 1) * D + x].into();
                    b.assert_zero(out - lin(s * D, terms));
                }
            }
        }
        if groups::on(NTT_RANGE) {
            for &r in &local[..D] {
                b.push_interaction(RANGE_BUS, [r], Count::bounded(AB::Expr::ONE, 1));
            }
        }
        if groups::on(NTT_SEND) {
            let last = stages - 1;
            let hat: Vec<AB::Expr> = (maps[last].iter())
                .map(|terms| lin(last * D, terms))
                .collect();
            for (c, part) in hat.chunks(chunk).enumerate() {
                let fields: Vec<AB::Expr> =
                    [AB::Expr::from_usize(TAG_XFER as usize + c), pre[1].into()]
                        .into_iter()
                        .chain(part.iter().cloned())
                        .collect();
                b.push_interaction(XFER_BUS, fields, Count::bounded(pre[0].into(), 1));
            }
        }
    }
}

/// T_ntt's trace (zero ring columns) from the lifted coefficients of every polynomial, `i·m + j`
/// in order, and the transform it sends of each.
pub fn ntt_trace(air: &NttAir, r: &[Val]) -> (RowMajorMatrix<Val>, Vec<Vec<Val>>) {
    let width = air.width() + RING_MAIN;
    let mut t = RowMajorMatrix::new(Val::zero_vec(air.height() * width), width);
    let mut hats = Vec::with_capacity(r.len() / D);
    for (row, coeffs) in t.values.chunks_exact_mut(width).zip(r.as_chunks::<D>().0) {
        row[..D].copy_from_slice(coeffs);
        let mut snaps = air.ntt().forward_stages(coeffs);
        for (k, snap) in snaps.iter().take(air.layout.stages - 1).enumerate() {
            row[(k + 1) * D..][..D].copy_from_slice(snap);
        }
        hats.push(snaps.pop().unwrap_or_default());
        for s in &mut snaps {
            s.fill(Val::ZERO);
        }
    }
    (t, hats)
}
