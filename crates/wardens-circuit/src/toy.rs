//! Toy tables. `Table` is the enum dispatch every batch uses (`prove_batch` takes one AIR
//! type); later tables become new variants. Upstream hash AIRs are embedded unmodified, with
//! wrapper columns after theirs and one bus send each. Every table joins the blind ring
//! (`crate::blind`): its ring columns follow its own main and preprocessed columns.

use core::borrow::{Borrow, BorrowMut};

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_keccak::KeccakF;
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use p3_uni_stark::SubAirBuilder;

use crate::blind::{self, RING_MAIN, RING_PRE, RingValues};
use crate::config::{MIN_TABLE_HEIGHT, Val};

pub const CUBE_BUS: &str = "cube";
pub const KECCAK_BUS: &str = "keccak";
/// Keccak bus tuple: 25 input lanes then 25 output lanes, four 16-bit limbs each.
pub const KECCAK_BUS_WIDTH: usize = 2 * 25 * U64_LIMBS;

/// Fixed column `x = row`; main `(x, y)` with `x` equal to the fixed column and `y = x^3`;
/// sends `(x, y)` on `cube` once per row.
#[derive(Clone, Debug)]
pub struct Producer {
    pub height: usize,
}

/// Main `(a, b)`; receives `(a, b)` on `cube` once per row, so `b = a^3` holds only through
/// the bus.
#[derive(Clone, Debug)]
pub struct Consumer {
    pub height: usize,
}

/// Upstream `KeccakAir`; its own `export` flag (boolean, set only on a final round row) is
/// the multiplicity of the send, so no wrapper column is needed.
#[derive(Clone, Debug)]
pub struct KeccakTable {
    pub height: usize,
}

/// Receives `width`-element tuples on `bus` on the first `used` rows, selected by a fixed
/// column so the verifier fixes how many messages are consumed.
#[derive(Clone, Debug)]
pub struct Sink {
    pub bus: &'static str,
    pub width: usize,
    pub height: usize,
    pub used: usize,
}

/// Fixed column `t = row`; main `x` with `x = t_next − 1` on every transition, the only toy
/// table that reads a preprocessed next row.
#[derive(Clone, Debug)]
pub struct Ramp {
    pub height: usize,
}

#[derive(Clone, Debug)]
pub enum Table {
    Producer(Producer),
    Consumer(Consumer),
    Keccak(KeccakTable),
    Sink(Sink),
    Ramp(Ramp),
}

impl Table {
    /// Main width without the ring columns.
    pub const fn inner_width(&self) -> usize {
        match self {
            Self::Producer(_) | Self::Consumer(_) => 2,
            Self::Keccak(_) => NUM_KECCAK_COLS,
            Self::Sink(s) => s.width,
            Self::Ramp(_) => 1,
        }
    }

    const fn inner_preprocessed_width(&self) -> usize {
        matches!(self, Self::Producer(_) | Self::Sink(_) | Self::Ramp(_)) as usize
    }

    const fn height(&self) -> usize {
        match self {
            Self::Producer(Producer { height })
            | Self::Consumer(Consumer { height })
            | Self::Keccak(KeccakTable { height })
            | Self::Sink(Sink { height, .. })
            | Self::Ramp(Ramp { height }) => *height,
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Self::Producer(Producer { height }) | Self::Ramp(Ramp { height }) => Some(
                RowMajorMatrix::new_col((0..*height as u64).map(F::from_u64).collect()),
            ),
            Self::Sink(s) => Some(RowMajorMatrix::new_col(
                (0..s.height).map(|r| F::from_bool(r < s.used)).collect(),
            )),
            _ => None,
        }
    }
}

impl<F: Field> BaseAir<F> for Table {
    fn width(&self) -> usize {
        self.inner_width() + RING_MAIN
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Keccak(_) => <KeccakAir as BaseAir<F>>::main_next_row_columns(&KeccakAir {}),
            _ => vec![],
        }
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        match self {
            Self::Keccak(_) => <KeccakAir as BaseAir<F>>::max_constraint_degree(&KeccakAir {}),
            _ => None,
        }
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        Some(blind::with_ring_preprocessed(
            self.inner_preprocessed(),
            self.height(),
        ))
    }

    fn preprocessed_width(&self) -> usize {
        self.inner_preprocessed_width() + RING_PRE
    }

    fn preprocessed_next_row_columns(&self) -> Vec<usize> {
        match self {
            Self::Ramp(_) => vec![0],
            _ => vec![],
        }
    }
}

impl<AB: InteractionBuilder> Air<AB> for Table
where
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        match self {
            Self::Producer(_) => {
                let main = builder.main();
                let (x, y) = (main.current_slice()[0], main.current_slice()[1]);
                let fixed = builder.preprocessed().current_slice()[0];
                builder.assert_eq(x, fixed);
                builder.assert_eq(y, x.into() * x.into() * x.into());
                builder.push_interaction(CUBE_BUS, [x, y], 1);
            }
            Self::Consumer(_) => {
                let main = builder.main();
                let (a, b) = (main.current_slice()[0], main.current_slice()[1]);
                builder.push_interaction(CUBE_BUS, [a, b], -1);
            }
            Self::Keccak(_) => {
                let mut sub =
                    SubAirBuilder::<AB, KeccakAir, AB::Var>::new(builder, 0..NUM_KECCAK_COLS);
                KeccakAir {}.eval(&mut sub);
                let main = builder.main();
                let cols: &KeccakCols<AB::Var> = main.current_slice()[..NUM_KECCAK_COLS].borrow();
                let mut fields: Vec<AB::Var> = Vec::with_capacity(KECCAK_BUS_WIDTH);
                for y in 0..5 {
                    for x in 0..5 {
                        fields.extend(cols.preimage[y][x]);
                    }
                }
                for y in 0..5 {
                    for x in 0..5 {
                        fields.extend((0..U64_LIMBS).map(|l| cols.a_prime_prime_prime(y, x, l)));
                    }
                }
                builder.push_interaction(KECCAK_BUS, fields, Count::bounded(cols.export.into(), 1));
            }
            Self::Sink(s) => {
                let main = builder.main();
                let fields: Vec<AB::Var> = main.current_slice()[..s.width].to_vec();
                let sel = builder.preprocessed().current_slice()[0];
                builder.push_interaction(s.bus, fields, -Count::bounded(sel.into(), 1));
            }
            Self::Ramp(_) => {
                let x = builder.main().current_slice()[0];
                let t_next = builder.preprocessed().next_slice()[0];
                builder
                    .when_transition()
                    .assert_eq(x.into() + AB::Expr::ONE, t_next);
            }
        }
        blind::eval_ring(builder, self.inner_width(), self.inner_preprocessed_width());
    }
}

/// AIRs and traces of one batch proof, in instance order.
#[derive(Clone)]
pub struct Batch {
    pub airs: Vec<Table>,
    pub traces: Vec<RowMajorMatrix<Val>>,
}

impl Batch {
    pub fn heights(&self) -> Vec<usize> {
        self.traces.iter().map(|t| t.height()).collect()
    }

    /// Appends `air` with its own columns `trace`; its ring columns start at zero, so the batch
    /// proves without masking until `fill_ring`.
    pub fn push(&mut self, air: Table, trace: RowMajorMatrix<Val>) {
        let inner = trace.width();
        let width = inner + RING_MAIN;
        let mut values = Val::zero_vec(trace.height() * width);
        for (row, src) in values.chunks_exact_mut(width).zip(trace.row_slices()) {
            row[..inner].copy_from_slice(src);
        }
        self.airs.push(air);
        self.traces.push(RowMajorMatrix::new(values, width));
    }

    /// Writes the ring values; `rho` holds one pair per table, in instance order.
    pub fn fill_ring(&mut self, rho: &RingValues) {
        for (i, (air, trace)) in self.airs.iter().zip(&mut self.traces).enumerate() {
            rho.fill(i, trace, air.inner_width());
        }
    }
}

/// Producer with `x = 0..height` and a consumer holding the same rows in another order.
pub fn push_cube_pair(batch: &mut Batch, height: usize) {
    let cube = |x: u64| {
        let v = Val::from_u64(x);
        [v, v * v * v]
    };
    let prod = (0..height as u64).flat_map(cube).collect();
    // x -> 5x + 3 is a bijection modulo a power of two.
    let n = height as u64;
    let cons = (0..n).flat_map(|i| cube((5 * i + 3) % n)).collect();
    batch.push(
        Table::Producer(Producer { height }),
        RowMajorMatrix::new(prod, 2),
    );
    batch.push(
        Table::Consumer(Consumer { height }),
        RowMajorMatrix::new(cons, 2),
    );
}

/// Keccak table over `inputs` (at least `MIN_TABLE_HEIGHT` rows) and its sink.
pub fn push_keccak(batch: &mut Batch, inputs: &[[u64; 25]]) {
    // Fewer than three permutations would round to 64 rows, under the ZK minimum.
    let min_perms = (MIN_TABLE_HEIGHT / 2) / NUM_ROUNDS + 1;
    let mut padded = inputs.to_vec();
    padded.resize(inputs.len().max(min_perms), [0; 25]);
    let mut trace = p3_keccak_air::generate_trace_rows::<Val>(padded, 0);
    for p in 0..inputs.len() {
        let r = p * NUM_ROUNDS + NUM_ROUNDS - 1;
        let row: &mut KeccakCols<Val> =
            trace.values[r * NUM_KECCAK_COLS..(r + 1) * NUM_KECCAK_COLS].borrow_mut();
        row.export = Val::ONE;
    }
    let limbs = |lane: u64| (0..U64_LIMBS).map(move |l| Val::from_u64((lane >> (16 * l)) & 0xffff));
    let height = trace.height();
    let mut sink: Vec<Val> = inputs
        .iter()
        .flat_map(|input| {
            let output = KeccakF.permute(*input);
            let lanes: Vec<u64> = input.iter().chain(output.iter()).copied().collect();
            lanes.into_iter().flat_map(limbs)
        })
        .collect();
    sink.resize(height * KECCAK_BUS_WIDTH, Val::ZERO);
    batch.push(Table::Keccak(KeccakTable { height }), trace);
    push_sink(batch, KECCAK_BUS, KECCAK_BUS_WIDTH, inputs.len(), sink);
}

fn push_sink(batch: &mut Batch, bus: &'static str, width: usize, used: usize, values: Vec<Val>) {
    let trace = RowMajorMatrix::new(values, width);
    let height = trace.height();
    batch.push(
        Table::Sink(Sink {
            bus,
            width,
            height,
            used,
        }),
        trace,
    );
}

#[cfg(test)]
fn cube_batch() -> Batch {
    let mut batch = Batch {
        airs: vec![],
        traces: vec![],
    };
    push_cube_pair(&mut batch, 256);
    batch
}

/// Cube pair, Keccak table and sink: every toy bus, four tables.
#[cfg(test)]
pub(crate) fn hash_batch() -> Batch {
    let mut batch = cube_batch();
    let inputs: Vec<[u64; 25]> = (0..2u64)
        .map(|p| core::array::from_fn(|i| p.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ i as u64))
        .collect();
    push_keccak(&mut batch, &inputs);
    batch
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;
    use crate::config::{ProverConfig, PublicConfig};
    use crate::stark::{StarkError, prove, setup, verify};

    fn prove_and_verify(batch: &Batch) -> Result<usize, StarkError> {
        let mut batch = batch.clone();
        batch.fill_ring(&RingValues::from_os(batch.airs.len())?);
        let heights = batch.heights();
        let pvs = vec![vec![]; batch.airs.len()];
        let prover_setup = setup(&PublicConfig::new(), &batch.airs, &heights)?;
        let cfg = ProverConfig::from_os()?;
        let proof = prove(&cfg, &prover_setup, &batch.airs, &batch.traces, &pvs)?;
        // The verifier rebuilds its own setup from the AIRs and heights.
        let vd = setup(&PublicConfig::new(), &batch.airs, &heights)?;
        verify(
            &PublicConfig::new(),
            &vd.common,
            &batch.airs,
            &heights,
            &proof,
            &pvs,
        )?;
        Ok(postcard::to_allocvec(&proof).unwrap().len())
    }

    /// A tampered witness must be rejected by the bus: by the prover's debug lookup check in
    /// debug builds, by the verifier's LogUp terminal check in release builds.
    fn assert_rejected(batch: &Batch) {
        match catch_unwind(AssertUnwindSafe(|| prove_and_verify(batch))) {
            Err(_) if cfg!(debug_assertions) => {}
            Err(_) => panic!("prover panicked in a release build"),
            Ok(Err(StarkError::Verify(e))) => {
                assert!(e.contains("Lookup"), "unexpected rejection: {e}")
            }
            Ok(other) => panic!("tampered batch not rejected by the bus: {other:?}"),
        }
    }

    #[test]
    fn cube_pair_proves_and_verifies() {
        prove_and_verify(&cube_batch()).unwrap();
    }

    #[test]
    fn tampered_consumer_is_rejected() {
        let mut batch = cube_batch();
        // b != a^3 on one consumer row; only the bus catches it.
        let w = batch.traces[1].width;
        batch.traces[1].values[5 * w + 1] += Val::ONE;
        assert_rejected(&batch);
    }

    /// Under compact openings (the ballot config) the verifier evaluates a preprocessed next row
    /// itself: the ramp proves and verifies, and a row off by one is refused.
    #[test]
    fn preprocessed_next_row_is_evaluated_by_compact_openings() {
        assert!(PublicConfig::new().compact());
        let mut batch = cube_batch();
        let height = 256;
        let ramp = RowMajorMatrix::new_col((0..height as u64).map(Val::from_u64).collect());
        batch.push(Table::Ramp(Ramp { height }), ramp);
        prove_and_verify(&batch).unwrap();
        let w = batch.traces[2].width;
        batch.traces[2].values[7 * w] += Val::ONE;
        match catch_unwind(AssertUnwindSafe(|| prove_and_verify(&batch))) {
            Err(_) if cfg!(debug_assertions) => {}
            Ok(Err(StarkError::Verify(e))) => assert!(e.contains("OodEvaluationMismatch"), "{e}"),
            other => panic!("not refused: {:?}", other.map(|r| r.map(|_| ()))),
        }
    }

    #[test]
    fn hash_tables_prove_and_verify_with_own_inputs() {
        let bytes = prove_and_verify(&hash_batch()).unwrap();
        assert!(bytes > 0);
    }

    #[test]
    fn wrong_keccak_output_in_sink_is_rejected() {
        let mut batch = hash_batch();
        batch.traces[3].values[KECCAK_BUS_WIDTH / 2] += Val::ONE;
        assert_rejected(&batch);
    }

    const CHILD_DIR_ENV: &str = "STARK_TOY_CHILD_DIR";

    /// On the toy batch, the parent re-runs this test binary, whose child rebuilds the
    /// setup and verifies; nothing is shared in memory with the prover.
    #[test]
    fn cross_process_verify() {
        let batch = cube_batch();
        let pvs = vec![vec![]; batch.airs.len()];
        let pd = setup(&PublicConfig::new(), &batch.airs, &batch.heights()).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let proof = prove(&cfg, &pd, &batch.airs, &batch.traces, &pvs).unwrap();
        let bytes = crate::wire::encode_proof(&proof).unwrap();

        // Unit tests have no CARGO_TARGET_TMPDIR; the test binary lives under target/.
        let exe = std::env::current_exe().unwrap();
        let dir = exe
            .parent()
            .unwrap()
            .join(format!("toy_cross_process_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("proof.bin"), &bytes).unwrap();
        let marker = dir.join("verified");
        let _ = std::fs::remove_file(&marker);
        let out = std::process::Command::new(exe)
            .args([
                "--exact",
                "toy::tests::child_verify",
                "--ignored",
                "--nocapture",
            ])
            .env(CHILD_DIR_ENV, &dir)
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "child failed:\n{log}");
        assert!(marker.exists(), "child did not verify:\n{log}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Run only by `cross_process_verify`, which sets `STARK_TOY_CHILD_DIR`.
    #[test]
    #[ignore = "child process of cross_process_verify"]
    fn child_verify() {
        let Some(dir) = std::env::var_os(CHILD_DIR_ENV).map(std::path::PathBuf::from) else {
            return;
        };
        let bytes = std::fs::read(dir.join("proof.bin")).unwrap();
        let proof = crate::wire::decode_proof(&bytes).unwrap();
        let batch = cube_batch();
        let heights = batch.heights();
        let pvs = vec![vec![]; batch.airs.len()];
        let vd = setup(&PublicConfig::new(), &batch.airs, &heights).unwrap();
        verify(
            &PublicConfig::new(),
            &vd.common,
            &batch.airs,
            &heights,
            &proof,
            &pvs,
        )
        .unwrap();
        std::fs::write(dir.join("verified"), b"ok").unwrap();
    }
}
