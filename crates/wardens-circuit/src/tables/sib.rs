//! T_sib (STATEMENT.md §SIB): `c = SampleInBall(c̃')` exactly as FIPS 204 Algorithm 29 on the
//! first SHAKE256 squeeze block. Row `r < 128` holds the state before squeeze byte `8 + r`; row
//! 128 holds the final state, which must have taken all 49 steps (exhaustion rejects). Rows
//! 128..255 shift that state two coefficients per row and send them to T_poly on `c_coef`.

use ballot::mldsa_ref::{N, SIB_BLOCK, SibTrace, TAU};
use p3_air::{AirBuilder, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroizing;

use crate::blind::RING_MAIN;
use crate::bus::{C_COEF_BUS, SIB_BYTE_BUS, SIB_SIGN_BUS, TAG_C, TAG_SIBB, TAG_SIGN};
use crate::config::Val;
use crate::groups;

pub const SIB_BITS: &str = "SIB-BITS";
pub const SIB_INIT: &str = "SIB-INIT";
pub const SIB_ONE: &str = "SIB-ONE";
pub const SIB_BYTE: &str = "SIB-BYTE";
pub const SIB_CMP: &str = "SIB-CMP";
pub const SIB_AS: &str = "SIB-AS";
pub const SIB_SEL: &str = "SIB-SEL";
pub const SIB_SGN: &str = "SIB-SGN";
pub const SIB_MV: &str = "SIB-MV";
pub const SIB_UPD: &str = "SIB-UPD";
pub const SIB_STEP: &str = "SIB-STEP";
pub const SIB_HB: &str = "SIB-HB";
pub const SIB_SIGN: &str = "SIB-SIGN";
pub const SIB_DONE: &str = "SIB-DONE";
pub const SIB_SHIFT: &str = "SIB-SHIFT";
pub const SIB_EMIT: &str = "SIB-EMIT";

pub const SIB_HEIGHT: usize = 256;
/// Squeeze bytes 8..135, one per processing row; the first 8 bytes are the sign bits.
const ROWS: usize = SIB_BLOCK - 8;
/// Step `s` places position `i = I0 + s`.
const I0: usize = N - TAU;
const _: () = assert!(ROWS == 128 && 2 * ROWS == N && ROWS + 1 < SIB_HEIGHT);

// Main columns.
const C: usize = 0;
const HB: usize = C + N;
/// One-hot step `st[0..49]`; `st[49]` = done.
const ST: usize = HB + 64;
const BB: usize = ST + TAU + 1;
const DB: usize = BB + 8;
const ACC: usize = DB + 8;
const AS: usize = ACC + 1;
const SEL: usize = AS + TAU;
const SGN: usize = SEL + N;
const MV: usize = SGN + 1;
pub const SIB_WIDTH: usize = MV + 1;

// Preprocessed columns.
const PROC: usize = 0;
const STC: usize = 1;
const FIRST: usize = 2;
const DONE_CHK: usize = 3;
const SHIFT: usize = 4;
const EMIT: usize = 5;
const BTAG: usize = 6;
const MTAG: usize = 7;
pub const SIB_PRE_WIDTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SibError {
    #[error("sampleinball needs more than one squeeze block")]
    Exhausted,
}

/// The SampleInBall table; it has no parameter (the policy does not change it).
#[derive(Clone, Debug, Default)]
pub struct SibAir;

impl SibAir {
    pub(crate) fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let values = (0..SIB_HEIGHT)
            .flat_map(|r| {
                let emit = r >= ROWS;
                [
                    F::from_bool(r < ROWS),
                    F::from_bool(r <= ROWS),
                    F::from_bool(r == 0),
                    F::from_bool(r == ROWS),
                    F::from_bool(emit && r + 1 < SIB_HEIGHT),
                    F::from_bool(emit),
                    F::from_usize(if emit { 0 } else { TAG_SIBB as usize + 8 + r }),
                    F::from_usize(if emit {
                        TAG_C as usize + 2 * (r - ROWS)
                    } else {
                        0
                    }),
                ]
            })
            .collect();
        RowMajorMatrix::new(values, SIB_PRE_WIDTH)
    }

    pub(crate) fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let main = b.main();
        let local: Vec<AB::Var> = main.current_slice().to_vec();
        let next: Vec<AB::Var> = main.next_slice().to_vec();
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        if local.len() < SIB_WIDTH || next.len() < SIB_WIDTH || pre.len() < SIB_PRE_WIDTH {
            // Unreachable: windows are sized from the AIR. Fail closed anyway.
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let x = |row: &[AB::Var], c: usize| -> AB::Expr { row[c].into() };
        let p = |c: usize| x(&pre, c);
        let pow = |k: usize| AB::F::from_u32(1 << k);
        let bits = |start: usize, n: usize| -> AB::Expr {
            (0..n).map(|k| x(&local, start + k) * pow(k)).sum()
        };
        let one = || AB::Expr::ONE;
        let proc = p(PROC);
        let byte = bits(BB, 8);
        let st = |s: usize| x(&local, ST + s);
        let step_i: AB::Expr = (0..TAU)
            .map(|s| st(s) * AB::F::from_usize(I0 + s))
            .sum::<AB::Expr>()
            + st(TAU) * AB::F::from_usize(N - 1);
        let ae: AB::Expr = (0..TAU).map(|s| x(&local, AS + s)).sum();
        let acc = x(&local, ACC);

        if groups::on(SIB_BITS) {
            let cols = (HB..ST + TAU + 1)
                .chain(BB..DB)
                .chain([ACC])
                .chain(SEL..SEL + N);
            for c in cols {
                b.assert_bool(local[c]);
            }
        }
        if groups::on(SIB_INIT) {
            for k in 0..N {
                b.when_first_row().assert_zero(x(&local, C + k));
            }
            b.when_first_row().assert_one(st(0));
            for s in 1..=TAU {
                b.when_first_row().assert_zero(st(s));
            }
        }
        if groups::on(SIB_ONE) {
            let sum: AB::Expr = (0..=TAU).map(st).sum();
            b.assert_zero(p(STC) * (sum - one()));
        }
        if groups::on(SIB_BYTE) {
            let count = -Count::bounded(proc.clone(), 1);
            b.push_interaction(SIB_BYTE_BUS, [p(BTAG), byte.clone()], count);
        }
        if groups::on(SIB_CMP) {
            for &v in &local[DB..ACC] {
                b.assert_bool(v);
            }
            let gap = step_i.clone() - byte.clone() + (one() - acc.clone()) * AB::F::from_u32(256);
            b.assert_zero(proc.clone() * (gap - bits(DB, 8)));
        }
        if groups::on(SIB_AS) {
            for s in 0..TAU {
                b.assert_eq(x(&local, AS + s), st(s) * acc.clone());
            }
        }
        if groups::on(SIB_SEL) {
            let count: AB::Expr = (0..N).map(|k| x(&local, SEL + k)).sum();
            let pos: AB::Expr = (0..N)
                .map(|k| x(&local, SEL + k) * AB::F::from_usize(k))
                .sum();
            b.assert_zero(proc.clone() * (count - ae.clone()));
            b.assert_zero(proc.clone() * (pos - byte.clone() * ae));
        }
        if groups::on(SIB_SGN) {
            let sgn: AB::Expr = (0..TAU).map(|s| st(s) * x(&local, HB + s)).sum();
            b.assert_eq(x(&local, SGN), sgn);
        }
        if groups::on(SIB_MV) {
            let mv: AB::Expr = (0..N).map(|k| x(&local, SEL + k) * x(&local, C + k)).sum();
            b.assert_eq(x(&local, MV), mv);
        }
        if groups::on(SIB_UPD) {
            // Relies on c[i] = 0 before step i: every earlier write is at a position ≤ an earlier i.
            let signed = one() - x(&local, SGN).double();
            for k in 0..N {
                let ck = x(&local, C + k);
                let mut rhs = ck.clone() + x(&local, SEL + k) * (signed.clone() - ck);
                if let Some(s) = k.checked_sub(I0) {
                    rhs += x(&local, AS + s) * x(&local, MV);
                }
                b.assert_zero(proc.clone() * (x(&next, C + k) - rhs));
            }
        }
        if groups::on(SIB_STEP) {
            let a = |s: Option<usize>| -> AB::Expr {
                s.filter(|&s| s < TAU)
                    .map_or(AB::Expr::ZERO, |s| x(&local, AS + s))
            };
            for s in 0..=TAU {
                let moved = st(s) - a(Some(s)) + a(s.checked_sub(1));
                b.assert_zero(proc.clone() * (x(&next, ST + s) - moved));
            }
        }
        if groups::on(SIB_HB) {
            for k in 0..64 {
                b.when_transition()
                    .assert_eq(x(&next, HB + k), x(&local, HB + k));
            }
        }
        if groups::on(SIB_SIGN) {
            let limb = |t: usize| bits(HB + 16 * t, 16);
            let fields = core::iter::once(AB::Expr::from_u32(TAG_SIGN)).chain((0..4).map(limb));
            b.push_interaction(SIB_SIGN_BUS, fields, -Count::bounded(p(FIRST), 1));
        }
        if groups::on(SIB_DONE) {
            b.assert_zero(p(DONE_CHK) * (st(TAU) - one()));
        }
        if groups::on(SIB_SHIFT) {
            for k in 0..N - 2 {
                b.assert_zero(p(SHIFT) * (x(&next, C + k) - x(&local, C + k + 2)));
            }
        }
        if groups::on(SIB_EMIT) {
            for k in 0..2 {
                let tag = p(MTAG) + AB::Expr::from_usize(k);
                let count = Count::bounded(p(EMIT), 1);
                b.push_interaction(C_COEF_BUS, [tag, x(&local, C + k)], count);
            }
        }
    }
}

/// One processing row's decisions. `Default` is the honest run (FIPS 204 Algorithm 29); tests
/// override single decisions to build traces that break one constraint group.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Tweak {
    /// Added to the state before row `r` is written.
    pub poke: Option<(usize, i64)>,
    /// Sign bits written on this row.
    pub hb: Option<u64>,
    pub acc: Option<bool>,
    /// Whether the step moves (`as` set); honest: accepted and not done.
    pub moves: Option<bool>,
    pub sel: Option<Option<usize>>,
    pub sgn: Option<bool>,
    pub mv: Option<i64>,
    /// The step does not advance although it moved.
    pub stall: bool,
}

/// Full-width trace of `Table::Sib` (zero ring columns) from the squeeze block of the
/// credential's witness; `Exhausted` if 49 steps do not fit in it.
pub fn sib_trace(w: &SibTrace) -> Result<RowMajorMatrix<Val>, SibError> {
    let (mut t, done) = fill_sib(&w.squeeze, |_| Tweak::default());
    if !done {
        t.values.fill(Val::ZERO);
        return Err(SibError::Exhausted);
    }
    Ok(t)
}

/// Rows from the squeeze block under `tweak(r)`, and whether row 128 is done. Every column the
/// constraints define from others (`i`, `db`, `as`, `sgn`, `mv`, the update and the shift)
/// follows the row's decisions, so a tweak breaks only the group that checks that decision.
pub(crate) fn fill_sib(
    squeeze: &[u8; SIB_BLOCK],
    tweak: impl Fn(usize) -> Tweak,
) -> (RowMajorMatrix<Val>, bool) {
    let width = SIB_WIDTH + RING_MAIN;
    let mut t = RowMajorMatrix::new(Val::zero_vec(SIB_HEIGHT * width), width);
    let (signs, bytes) = squeeze.split_at(8);
    let mut sign_bytes = Zeroizing::new([0u8; 8]);
    sign_bytes.copy_from_slice(signs);
    let signs = Zeroizing::new(u64::from_le_bytes(*sign_bytes));
    let mut c = Zeroizing::new([0i64; N]);
    let mut st = 0usize;
    for (r, row) in t.values.chunks_exact_mut(width).enumerate() {
        let tw = tweak(r);
        if let Some((k, d)) = tw.poke
            && let Some(v) = c.get_mut(k)
        {
            *v += d;
        }
        for (cell, &v) in row[C..HB].iter_mut().zip(c.iter()) {
            *cell = Val::from_i64(v);
        }
        let hb = tw.hb.unwrap_or(*signs);
        write_bits(&mut row[HB..ST], hb);
        row[ST + st] = Val::ONE;
        let sign = st < TAU && (hb >> st) & 1 == 1;
        let Some(&b) = bytes.get(r) else {
            // Emit phase: frozen state, shifted two coefficients per row.
            row[SGN] = Val::from_bool(sign);
            c.copy_within(2.., 0);
            c[N - 2..].fill(0);
            continue;
        };
        let b = usize::from(b);
        let i = if st < TAU { I0 + st } else { N - 1 };
        let acc = tw.acc.unwrap_or(b <= i);
        let moves = st < TAU && tw.moves.unwrap_or(acc);
        let sel = tw.sel.unwrap_or(moves.then_some(b)).filter(|&j| j < N);
        let sgn = tw.sgn.unwrap_or(sign);
        let mv = tw.mv.unwrap_or(sel.map_or(0, |j| c[j]));
        write_bits(&mut row[BB..DB], b as u64);
        let gap = i as i64 - b as i64 + if acc { 0 } else { 256 };
        write_bits(&mut row[DB..ACC], gap.rem_euclid(256) as u64);
        row[ACC] = Val::from_bool(acc);
        if moves {
            row[AS + st] = Val::ONE;
        }
        if let Some(j) = sel {
            row[SEL + j] = Val::ONE;
            c[j] = 1 - 2 * i64::from(sgn);
        }
        row[SGN] = Val::from_bool(sgn);
        row[MV] = Val::from_i64(mv);
        if moves {
            c[I0 + st] += mv;
            st += usize::from(!tw.stall);
        }
    }
    (t, st == TAU)
}

fn write_bits(cells: &mut [Val], x: u64) {
    for (k, cell) in cells.iter_mut().enumerate() {
        *cell = Val::from_bool((x >> k) & 1 == 1);
    }
}

/// Test stand-in for both neighbours of T_sib, playing the verifier: it sends the sign lane
/// and bytes of `squeeze` (as T_sponge, unless `None`) and receives `c` (as T_poly). Each end is
/// gated by the T_sib group it talks to, so a kill switch removes both ends of that bus.
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct Feed {
    pub squeeze: Option<[u8; SIB_BLOCK]>,
    /// Canonical field values of the coefficients T_poly receives.
    pub c: Box<[u64; N]>,
}

#[cfg(test)]
impl Feed {
    pub const HEIGHT: usize = 512;
    /// `(tag, v0..v3, sign_send, byte_send, c_recv)`: the sign lane, the bytes, then `c`.
    pub const PRE_WIDTH: usize = 8;

    pub fn preprocessed<F: Field>(&self) -> RowMajorMatrix<F> {
        let mut values = F::zero_vec(Self::HEIGHT * Self::PRE_WIDTH);
        let rows = values.as_chunks_mut::<{ Self::PRE_WIDTH }>().0;
        if let Some(sq) = &self.squeeze {
            let limb = |t: usize| F::from_u16(u16::from_le_bytes([sq[2 * t], sq[2 * t + 1]]));
            rows[0] = [
                F::from_u32(TAG_SIGN),
                limb(0),
                limb(1),
                limb(2),
                limb(3),
                F::ONE,
                F::ZERO,
                F::ZERO,
            ];
            for (r, row) in rows[1..=ROWS].iter_mut().enumerate() {
                row[0] = F::from_usize(TAG_SIBB as usize + 8 + r);
                row[1] = F::from_u8(sq[8 + r]);
                row[6] = F::ONE;
            }
        }
        for (m, row) in rows[ROWS + 1..ROWS + 1 + N].iter_mut().enumerate() {
            row[0] = F::from_usize(TAG_C as usize + m);
            row[1] = F::from_u64(self.c[m]);
            row[7] = F::ONE;
        }
        RowMajorMatrix::new(values, Self::PRE_WIDTH)
    }

    pub fn eval<AB: InteractionBuilder>(&self, b: &mut AB) {
        let pre: Vec<AB::Var> = b.preprocessed().current_slice().to_vec();
        let x = |c: usize| -> AB::Expr { pre[c].into() };
        if groups::on(SIB_SIGN) {
            b.push_interaction(SIB_SIGN_BUS, (0..5).map(x), Count::bounded(x(5), 1));
        }
        if groups::on(SIB_BYTE) {
            b.push_interaction(SIB_BYTE_BUS, [x(0), x(1)], Count::bounded(x(6), 1));
        }
        if groups::on(SIB_EMIT) {
            b.push_interaction(C_COEF_BUS, [x(0), x(1)], -Count::bounded(x(7), 1));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use ballot::keccak_ref::keccak_f1600;
    use ballot::mldsa_ref::sample_in_ball_block;
    use p3_air::symbolic::AirLayout;
    use p3_field::PrimeField64;
    use p3_lookup::InteractionSymbolicBuilder;
    use p3_matrix::Matrix;

    use super::*;
    use crate::blind::RingValues;
    use crate::config::{Challenge, ProverConfig, PublicConfig};
    use crate::groups::with_disabled;
    use crate::stark::{StarkError, prove, setup, verify};
    use crate::tables::keccak::{KeccakTable, fill_keccak};
    use crate::tables::sponge::testkit::base;
    use crate::tables::sponge::{
        self, PERM_SIB, SPG_BYTES, SPG_SIGN, SPONGE_PERMS, SpongeAir, fill_sponge,
    };
    use crate::tables::{Table, fill_ring};

    type Batch = (Vec<Table>, Vec<RowMajorMatrix<Val>>);

    /// The squeeze block of a real credential signature: perm 9's output, bytes 0..135.
    fn squeeze() -> [u8; SIB_BLOCK] {
        let mut s = base().inputs[PERM_SIB];
        keccak_f1600(&mut s);
        let bytes: Vec<u8> = s.iter().flat_map(|l| l.to_le_bytes()).collect();
        bytes[..SIB_BLOCK].try_into().unwrap()
    }

    /// `(i, b, accepted)` of each processing row of the honest run (`i = 255` once done).
    fn decisions(sq: &[u8; SIB_BLOCK]) -> Vec<(usize, usize, bool)> {
        let mut s = 0;
        (sq[8..].iter())
            .map(|&b| {
                let (i, b) = (if s < TAU { I0 + s } else { N - 1 }, usize::from(b));
                let acc = s < TAU && b <= i;
                s += usize::from(acc);
                (i, b, acc)
            })
            .collect()
    }

    fn row_where(sq: &[u8; SIB_BLOCK], f: impl Fn(usize, usize, bool) -> bool) -> usize {
        (decisions(sq).iter())
            .position(|&(i, b, a)| f(i, b, a))
            .unwrap()
    }

    /// What T_sib sends on `c_coef`: `c[0]`, `c[1]` of rows 128..255.
    fn emitted(t: &RowMajorMatrix<Val>) -> Box<[u64; N]> {
        let mut c = Box::new([0u64; N]);
        for (m, v) in c.iter_mut().enumerate() {
            *v = t.get(ROWS + m / 2, C + m % 2).unwrap().as_canonical_u64();
        }
        c
    }

    fn nonzero(c: &[u64; N]) -> usize {
        c.iter().filter(|&&v| v != 0).count()
    }

    fn ring(h: usize) -> RowMajorMatrix<Val> {
        RowMajorMatrix::new(Val::zero_vec(h * RING_MAIN), RING_MAIN)
    }

    /// T_sib over `sib`, and a feed that sends `sponge`'s block and receives what T_sib emits.
    fn unit(trace: RowMajorMatrix<Val>, sponge: &[u8; SIB_BLOCK]) -> Batch {
        let feed = Feed {
            squeeze: Some(*sponge),
            c: emitted(&trace),
        };
        (
            vec![Table::Sib(SibAir), Table::SibFeed(feed)],
            vec![trace, ring(Feed::HEIGHT)],
        )
    }

    fn tweaked(tweak: impl Fn(usize) -> Tweak) -> Batch {
        let sq = squeeze();
        unit(fill_sib(&sq, tweak).0, &sq)
    }

    fn at(row: usize, tw: Tweak) -> impl Fn(usize) -> Tweak {
        move |r| if r == row { tw } else { Tweak::default() }
    }

    /// T_keccak and T_sponge of the real L0 sponge, T_sib over `sib`, the `cred` and w1 feed of
    /// the sponge, and a `c` receiver for what T_sib emits.
    fn sponge_to_sib(sib: RowMajorMatrix<Val>) -> Batch {
        let b = base();
        let air = SpongeAir::new(&b.tr, &b.eid);
        let feed = sponge::Feed {
            cred: b.cred,
            w1: b.w1.clone(),
            squeeze: None,
        };
        let c = Feed {
            squeeze: None,
            c: emitted(&sib),
        };
        let airs = vec![
            Table::Keccak(KeccakTable::new(SPONGE_PERMS).unwrap()),
            Table::Sponge(air.clone()),
            Table::Sib(SibAir),
            Table::SpongeFeed(feed),
            Table::SibFeed(c),
        ];
        let traces = vec![
            fill_keccak(&b.inputs, KeccakTable::new(SPONGE_PERMS).unwrap().height()),
            fill_sponge(&air, &b.inputs),
            sib,
            ring(sponge::Feed::HEIGHT),
            ring(Feed::HEIGHT),
        ];
        (airs, traces)
    }

    fn run((airs, traces): &Batch) -> Result<(), StarkError> {
        let mut traces = traces.clone();
        fill_ring(airs, &mut traces, &RingValues::from_os(airs.len())?);
        let heights: Vec<usize> = traces.iter().map(Matrix::height).collect();
        let pvs = vec![vec![]; airs.len()];
        let pd = setup(&PublicConfig::new(), airs, &heights)?;
        let proof = prove(&ProverConfig::from_os()?, &pd, airs, &traces, &pvs)?;
        let vd = setup(&PublicConfig::new(), airs, &heights)?;
        verify(
            &PublicConfig::new(),
            &vd.common,
            airs,
            &heights,
            &proof,
            &pvs,
        )
    }

    /// Release: the verifier rejects with `want` in its error. Debug: the prover's constraint
    /// check may panic first.
    fn assert_rejected(batch: &Batch, want: &str) {
        match catch_unwind(AssertUnwindSafe(|| run(batch))) {
            Err(_) if cfg!(debug_assertions) => {}
            Err(_) => panic!("prover panicked in a release build"),
            Ok(Err(StarkError::Verify(e))) => assert!(e.contains(want), "rejected for {e}"),
            Ok(other) => panic!("cheat not rejected: {other:?}"),
        }
    }

    /// The cheat breaks a constraint, and verifies once `groups` are off: they reject it.
    fn assert_caught_by(groups: &[&'static str], batch: &Batch) {
        assert_rejected(batch, "OodEvaluationMismatch");
        with_disabled(groups, || run(batch)).unwrap();
    }

    /// The cheat unbalances a bus, and verifies once `groups` (both ends) are off.
    fn assert_bus_caught(groups: &[&'static str], batch: &Batch) {
        assert_rejected(batch, "Lookup");
        with_disabled(groups, || run(batch)).unwrap();
    }

    #[test]
    fn honest_trace_emits_mldsa_ref_challenge() {
        let sq = squeeze();
        let (c, accepts) = sample_in_ball_block(&sq).unwrap();
        let (t, done) = fill_sib(&sq, |_| Tweak::default());
        assert!(done);
        let want: Vec<u64> = c
            .iter()
            .map(|&v| Val::from_i64(v.into()).as_canonical_u64())
            .collect();
        assert_eq!(emitted(&t)[..], want[..]);
        let acc: Vec<bool> = decisions(&sq).iter().map(|d| d.2).collect();
        assert_eq!(acc, accepts);
        assert!(acc.contains(&false), "the real block has no rejected byte");
        let w = SibTrace {
            squeeze: sq,
            accepts,
        };
        assert_eq!(sib_trace(&w).unwrap().values, t.values);
    }

    #[test]
    fn exhausted_block_has_no_trace() {
        let mut sq = [0xFFu8; SIB_BLOCK];
        sq[8..55].fill(0);
        let w = SibTrace {
            squeeze: sq,
            accepts: [false; 128],
        };
        assert_eq!(sib_trace(&w).err(), Some(SibError::Exhausted));
    }

    #[test]
    fn constraint_degree_at_most_3() {
        let t = Table::Sib(SibAir);
        let sym = InteractionSymbolicBuilder::<Val, Challenge>::from_air(
            &t,
            AirLayout::from_air::<Val>(&t),
        );
        let max = (sym.base_constraints().iter())
            .map(|c| c.degree_multiple())
            .max();
        assert_eq!(max, Some(3));
    }

    #[test]
    fn honest_sib_verifies() {
        run(&tweaked(|_| Tweak::default())).unwrap();
    }

    #[test]
    fn neg_sib_cmp_accept_byte_above_i() {
        let r = row_where(&squeeze(), |i, b, _| b > i);
        let batch = tweaked(at(
            r,
            Tweak {
                acc: Some(true),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_CMP], &batch);
    }

    #[test]
    fn neg_sib_cmp_skip_acceptable_byte() {
        let r = row_where(&squeeze(), |i, _, a| a && i < N - 1);
        let batch = tweaked(at(
            r,
            Tweak {
                acc: Some(false),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_CMP], &batch);
    }

    #[test]
    fn neg_sib_sgn_wrong_sign_bit() {
        let sq = squeeze();
        let r = row_where(&sq, |_, _, a| a);
        let honest = sq[0] & 1 == 1;
        let batch = tweaked(at(
            r,
            Tweak {
                sgn: Some(!honest),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_SGN], &batch);
    }

    /// An accepted byte `b ≤ i` written at position 250 above `i = 207`.
    #[test]
    fn neg_sib_sel_write_above_i() {
        let r = row_where(&squeeze(), |i, b, a| a && i == I0 && b != 250);
        let batch = tweaked(at(
            r,
            Tweak {
                sel: Some(Some(250)),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_SEL], &batch);
    }

    /// A position above `i` changed on a row with no write.
    #[test]
    fn neg_sib_upd_direct_write_above_i() {
        let batch = tweaked(at(
            1,
            Tweak {
                poke: Some((N - 1, 1)),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_UPD], &batch);
    }

    /// A 50th entry written after the 49th step.
    #[test]
    fn neg_sib_sel_fifty_nonzero_entries() {
        let sq = squeeze();
        let (honest, _) = fill_sib(&sq, |_| Tweak::default());
        let zero = (0..N).find(|&k| emitted(&honest)[k] == 0).unwrap();
        let r = ROWS - 1;
        assert_eq!(decisions(&sq)[r].0, N - 1, "not done before the last row");
        let batch = tweaked(at(
            r,
            Tweak {
                sel: Some(Some(zero)),
                ..Tweak::default()
            },
        ));
        assert_eq!(nonzero(&emitted(&batch.1[0])), TAU + 1);
        assert_caught_by(&[SIB_SEL], &batch);
    }

    /// 47 positions taken from bytes 8..54, `i = 254` rejecting until byte 135: row 128 holds
    /// 48 entries and step 48 still pending.
    #[test]
    fn neg_sib_done_forty_eight_nonzero_entries() {
        let mut sq = [0xFFu8; SIB_BLOCK];
        sq[..8].fill(0x5A);
        sq[8..55].fill(0);
        sq[SIB_BLOCK - 1] = 1;
        let (t, done) = fill_sib(&sq, |_| Tweak::default());
        assert!(!done);
        assert_eq!(nonzero(&emitted(&t)), TAU - 1);
        assert_caught_by(&[SIB_DONE], &unit(t, &sq));
    }

    #[test]
    fn neg_sib_shift_emit_coefficient_altered() {
        let batch = tweaked(at(
            ROWS + 2,
            Tweak {
                poke: Some((4, 1)),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_SHIFT], &batch);
    }

    /// The receiver (T_poly) holds another coefficient than T_sib emits.
    #[test]
    fn neg_sib_emit_receiver_expects_other_c() {
        let mut batch = tweaked(|_| Tweak::default());
        if let Table::SibFeed(f) = &mut batch.0[1] {
            f.c[7] = Val::from_i64(-1 - (f.c[7] as i64)).as_canonical_u64();
        }
        assert_bus_caught(&[SIB_EMIT], &batch);
    }

    /// A byte bit of 2 standing for the next bit: the byte, hence every other constraint, is
    /// unchanged.
    #[test]
    fn neg_sib_bits_non_boolean_byte_bit() {
        let mut batch = tweaked(|_| Tweak::default());
        let t = &mut batch.1[0];
        let w = t.width;
        let (r, k) = (0..ROWS)
            .flat_map(|r| (0..7).map(move |k| (r, k)))
            .find(|&(r, k)| {
                t.values[r * w + BB + k] == Val::ZERO && t.values[r * w + BB + k + 1] == Val::ONE
            })
            .unwrap();
        t.values[r * w + BB + k] = Val::TWO;
        t.values[r * w + BB + k + 1] = Val::ZERO;
        assert_caught_by(&[SIB_BITS], &batch);
    }

    #[test]
    fn neg_sib_init_nonzero_start() {
        let batch = tweaked(at(
            0,
            Tweak {
                poke: Some((5, 1)),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_INIT], &batch);
    }

    /// Row 128 holds steps 0 and 49 at once. `SIB-STEP` and `SIB-ONE` each reject it (the
    /// one-hot rule is implied by the step machine), so both must be off.
    #[test]
    fn neg_sib_one_two_steps_at_row_128() {
        let mut batch = tweaked(|_| Tweak::default());
        let t = &mut batch.1[0];
        let w = t.width;
        let row = &mut t.values[ROWS * w..(ROWS + 1) * w];
        row[ST] = Val::ONE;
        row[SGN] = row[HB];
        assert_rejected(&batch, "OodEvaluationMismatch");
        with_disabled(&[SIB_STEP], || {
            assert_rejected(&batch, "OodEvaluationMismatch")
        });
        assert_caught_by(&[SIB_ONE, SIB_STEP], &batch);
    }

    #[test]
    fn neg_sib_as_accept_without_move() {
        let r = row_where(&squeeze(), |i, _, a| a && i < N - 1);
        let batch = tweaked(at(
            r,
            Tweak {
                moves: Some(false),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_AS], &batch);
    }

    #[test]
    fn neg_sib_mv_wrong_moved_value() {
        let r = row_where(&squeeze(), |i, b, a| a && b != i);
        let batch = tweaked(at(
            r,
            Tweak {
                mv: Some(1),
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_MV], &batch);
    }

    #[test]
    fn neg_sib_step_stalled_step() {
        let r = row_where(&squeeze(), |i, _, a| a && i < N - 1);
        let batch = tweaked(at(
            r,
            Tweak {
                stall: true,
                ..Tweak::default()
            },
        ));
        assert_caught_by(&[SIB_STEP], &batch);
    }

    /// The sign bit of a late step flipped from that step's row on.
    #[test]
    fn neg_sib_hb_sign_bits_change_midway() {
        let sq = squeeze();
        let r = row_where(&sq, |i, _, a| a && i == N - 10);
        let signs = u64::from_le_bytes(sq[..8].try_into().unwrap()) ^ (1 << (TAU - 10));
        let batch = tweaked(move |q| Tweak {
            hb: (q >= r).then_some(signs),
            ..Tweak::default()
        });
        assert_caught_by(&[SIB_HB], &batch);
    }

    /// T_sib samples from another byte than T_sponge squeezed.
    #[test]
    fn neg_sib_byte_byte_differs_from_sponge() {
        let sq = squeeze();
        let r = row_where(&sq, |_, _, a| a);
        let mut other = sq;
        other[8 + r] ^= 1;
        assert_bus_caught(
            &[SIB_BYTE],
            &unit(fill_sib(&other, |_| Tweak::default()).0, &sq),
        );
    }

    #[test]
    fn neg_sib_sign_sign_bits_differ_from_sponge() {
        let sq = squeeze();
        let mut other = sq;
        other[1] ^= 4;
        assert_bus_caught(
            &[SIB_SIGN],
            &unit(fill_sib(&other, |_| Tweak::default()).0, &sq),
        );
    }

    #[test]
    fn honest_sponge_to_sib_verifies() {
        run(&sponge_to_sib(fill_sib(&squeeze(), |_| Tweak::default()).0)).unwrap();
    }

    /// T_sib's sign lane differs from perm 9's output lane 0 in one limb.
    fn sign_lane_limb_changed() -> Batch {
        let mut other = squeeze();
        other[5] ^= 0x10;
        sponge_to_sib(fill_sib(&other, |_| Tweak::default()).0)
    }

    #[test]
    fn neg_spg_sign_lane_limb_changed() {
        assert_rejected(&sign_lane_limb_changed(), "Lookup");
    }

    #[test]
    fn kill_spg_sign_lane_limb_changed_verifies() {
        with_disabled(&[SPG_SIGN, SIB_SIGN], || run(&sign_lane_limb_changed())).unwrap();
    }

    /// T_sib consumes another squeeze byte than perm 9 output.
    fn squeeze_byte_changed() -> Batch {
        let mut other = squeeze();
        other[SIB_BLOCK - 1] ^= 0x80;
        sponge_to_sib(fill_sib(&other, |_| Tweak::default()).0)
    }

    #[test]
    fn neg_spg_bytes_squeeze_byte_changed() {
        assert_rejected(&squeeze_byte_changed(), "Lookup");
    }

    #[test]
    fn kill_spg_bytes_squeeze_byte_changed_verifies() {
        with_disabled(&[SPG_BYTES, SIB_BYTE], || run(&squeeze_byte_changed())).unwrap();
    }
}
