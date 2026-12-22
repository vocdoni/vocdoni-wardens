//! T_gate (STATEMENT.md "Checks" §GATE): one row per gate of the program, repeated for every
//! shard of the root. The program is preprocessed: operation, constant, the wires each row
//! reads and the fan-out of the wire it writes. The main columns are the two operands and the
//! output, each a `K` value as two base columns; wires are connected through the `wire` bus.

use ballot_sumcheck_proof::field::{K, base_to_k, k_to_base};
use ballots_aggr_proof::config::Val;
use ballots_aggr_proof::kexpr::KE;
use p3_air::WindowAccess;
use p3_field::PrimeCharacteristicRing;
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::dense::RowMajorMatrix;

use super::{WIRE_BUS, height};
use crate::groups;
use crate::program::{Op, Program};

/// Preprocessed columns.
pub const PRE_ADD: usize = 0;
pub const PRE_SUB: usize = 1;
pub const PRE_MUL: usize = 2;
pub const PRE_INV: usize = 3;
pub const PRE_ASSERT: usize = 4;
pub const PRE_CONST: usize = 5;
pub const PRE_KONST: usize = 6;
pub const PRE_SHARD: usize = 8;
pub const PRE_WIRE: usize = 9;
pub const PRE_A: usize = 10;
pub const PRE_B: usize = 11;
pub const PRE_USE_A: usize = 12;
pub const PRE_USE_B: usize = 13;
pub const PRE_FANOUT: usize = 14;
pub const GATE_PRE_WIDTH: usize = 15;

/// Main columns: `a`, `b`, `out`.
pub const COL_A: usize = 0;
pub const COL_B: usize = 2;
pub const COL_OUT: usize = 4;
pub const GATE_WIDTH: usize = 6;

#[derive(Clone, Debug)]
pub struct GateAir {
    pub program: Program,
    /// Shards per root proof; rows past the last shard's program are zero.
    pub n: usize,
    /// Public words of the root (`root::PUBLIC_WORDS`).
    pub public_words: usize,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TraceError {
    #[error("more shards than the root holds")]
    Count,
    #[error("shard {shard}: {wires} wire values for a program of {gates} gates")]
    Wires {
        shard: usize,
        wires: usize,
        gates: usize,
    },
    #[error("trace cell out of range")]
    Cell,
}

impl GateAir {
    pub fn new(program: Program, n: usize, public_words: usize) -> Self {
        Self {
            program,
            n,
            public_words,
        }
    }

    pub fn live_rows(&self) -> usize {
        self.n * self.program.len()
    }

    pub fn height(&self) -> usize {
        height(self.live_rows())
    }

    /// The row of gate `gate` of shard `shard`.
    pub fn row_of(&self, shard: usize, gate: usize) -> Option<usize> {
        (shard < self.n && gate < self.program.len()).then(|| shard * self.program.len() + gate)
    }

    pub(crate) fn preprocessed(&self) -> RowMajorMatrix<Val> {
        let h = self.height();
        let mut t = RowMajorMatrix::new(Val::zero_vec(h * GATE_PRE_WIDTH), GATE_PRE_WIDTH);
        for shard in 0..self.n {
            for (g, gate) in self.program.gates.iter().enumerate() {
                let Some(row) = self.row_of(shard, g) else {
                    continue;
                };
                let (ka, kb) = k_to_base(gate.konst);
                let (use_a, use_b) = match gate.op {
                    Op::Input | Op::Const => (false, false),
                    Op::Inv | Op::Assert => (true, false),
                    Op::Add | Op::Sub | Op::Mul => (true, true),
                };
                let fanout = self.program.fanout.get(g).copied().unwrap_or(0);
                let cells = [
                    Val::from_bool(gate.op == Op::Add),
                    Val::from_bool(gate.op == Op::Sub),
                    Val::from_bool(gate.op == Op::Mul),
                    Val::from_bool(gate.op == Op::Inv),
                    Val::from_bool(gate.op == Op::Assert),
                    Val::from_bool(gate.op == Op::Const),
                    ka,
                    kb,
                    Val::from_u64(shard as u64),
                    Val::from_u64(g as u64),
                    Val::from_u64(gate.a as u64),
                    Val::from_u64(gate.b as u64),
                    Val::from_bool(use_a),
                    Val::from_bool(use_b),
                    Val::from_u64(u64::from(fanout)),
                ];
                if let Some(r) = t
                    .values
                    .get_mut(row * GATE_PRE_WIDTH..(row + 1) * GATE_PRE_WIDTH)
                {
                    r.copy_from_slice(&cells);
                }
            }
        }
        t
    }

    pub(crate) fn eval<AB: InteractionBuilder<F = Val>>(&self, b: &mut AB) {
        let main = b.main();
        let cur: Vec<AB::Expr> = main.current_slice().iter().map(|v| (*v).into()).collect();
        let pre: Vec<AB::Expr> = b
            .preprocessed()
            .current_slice()
            .iter()
            .map(|v| (*v).into())
            .collect();
        if cur.len() != GATE_WIDTH || pre.len() != GATE_PRE_WIDTH {
            b.assert_zero(AB::Expr::ONE);
            return;
        }
        let at = |v: &Vec<AB::Expr>, i: usize| v.get(i).cloned().unwrap_or(AB::Expr::ZERO);
        let ke = |v: &Vec<AB::Expr>, i: usize| KE {
            a: at(v, i),
            b: at(v, i + 1),
        };
        let a = ke(&cur, COL_A);
        let bv = ke(&cur, COL_B);
        let out = ke(&cur, COL_OUT);
        let konst = ke(&pre, PRE_KONST);
        let one = KE {
            a: AB::Expr::ONE,
            b: AB::Expr::ZERO,
        };

        let gate = |b: &mut AB, sel: AB::Expr, d: KE<AB::Expr>| {
            b.assert_zero(sel.clone() * d.a);
            b.assert_zero(sel * d.b);
        };
        if groups::on("GATE-ADD") {
            gate(b, at(&pre, PRE_ADD), out.sub(&a.add(&bv)));
            gate(b, at(&pre, PRE_SUB), out.sub(&a.sub(&bv)));
        }
        if groups::on("GATE-MUL") {
            gate(b, at(&pre, PRE_MUL), out.sub(&a.mul(&bv)));
        }
        if groups::on("GATE-INV") {
            gate(b, at(&pre, PRE_INV), a.mul(&out).sub(&one));
        }
        if groups::on("GATE-ASSERT") {
            gate(b, at(&pre, PRE_ASSERT), a.clone());
        }
        if groups::on("GATE-CONST") {
            gate(b, at(&pre, PRE_CONST), out.sub(&konst));
        }

        // Wires: the output is provided `fanout` times, each operand required once.
        let shard = at(&pre, PRE_SHARD);
        b.push_interaction(
            WIRE_BUS,
            [shard.clone(), at(&pre, PRE_WIRE), out.a, out.b],
            Count::provided(-at(&pre, PRE_FANOUT)),
        );
        b.push_interaction(
            WIRE_BUS,
            [shard.clone(), at(&pre, PRE_A), a.a, a.b],
            Count::bounded(at(&pre, PRE_USE_A), 1),
        );
        b.push_interaction(
            WIRE_BUS,
            [shard, at(&pre, PRE_B), bv.a, bv.b],
            Count::bounded(at(&pre, PRE_USE_B), 1),
        );
    }
}

fn put(t: &mut RowMajorMatrix<Val>, row: usize, col: usize, v: K) -> Result<(), TraceError> {
    let (a, b) = k_to_base(v);
    let base = row * GATE_WIDTH + col;
    *t.values.get_mut(base).ok_or(TraceError::Cell)? = a;
    *t.values.get_mut(base + 1).ok_or(TraceError::Cell)? = b;
    Ok(())
}

/// Reads a `K` cell (tests and tampers).
pub fn get_k(t: &RowMajorMatrix<Val>, row: usize, col: usize) -> K {
    let base = row * GATE_WIDTH + col;
    base_to_k(
        t.values.get(base).copied().unwrap_or(Val::ZERO),
        t.values.get(base + 1).copied().unwrap_or(Val::ZERO),
    )
}

/// Writes a `K` cell (tests and tampers).
pub fn set_k(t: &mut RowMajorMatrix<Val>, row: usize, col: usize, v: K) {
    let _ = put(t, row, col, v);
}

/// T_gate's trace from the executed wire values of up to `n` shards.
pub fn gate_trace(air: &GateAir, wires: &[Vec<K>]) -> Result<RowMajorMatrix<Val>, TraceError> {
    if wires.len() > air.n {
        return Err(TraceError::Count);
    }
    let mut t = RowMajorMatrix::new(Val::zero_vec(air.height() * GATE_WIDTH), GATE_WIDTH);
    for (shard, w) in wires.iter().enumerate() {
        if w.len() != air.program.len() {
            return Err(TraceError::Wires {
                shard,
                wires: w.len(),
                gates: air.program.len(),
            });
        }
        for (g, gate) in air.program.gates.iter().enumerate() {
            let row = air.row_of(shard, g).ok_or(TraceError::Cell)?;
            let read = |i: usize| w.get(i).copied().unwrap_or(K::ZERO);
            let (a, bv) = match gate.op {
                Op::Input | Op::Const => (K::ZERO, K::ZERO),
                Op::Inv | Op::Assert => (read(gate.a), K::ZERO),
                Op::Add | Op::Sub | Op::Mul => (read(gate.a), read(gate.b)),
            };
            put(&mut t, row, COL_A, a)?;
            put(&mut t, row, COL_B, bv)?;
            put(&mut t, row, COL_OUT, read(g))?;
        }
    }
    Ok(t)
}
