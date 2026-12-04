//! S0 spike tables. `Table` is the enum dispatch every batch uses (`prove_batch` takes one AIR
//! type); later tables become new variants. Upstream hash AIRs are embedded unmodified, with
//! wrapper columns after theirs and one bus send each. Every table joins the blind ring
//! (`crate::blind`): its ring columns follow its own main and preprocessed columns.

use core::borrow::{Borrow, BorrowMut};

use p3_air::{Air, BaseAir, WindowAccess};
use p3_blake3_air::{Blake3Air, Blake3Cols, NUM_BLAKE3_COLS};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_keccak::KeccakF;
use p3_keccak_air::{KeccakAir, KeccakCols, NUM_KECCAK_COLS, NUM_ROUNDS, U64_LIMBS};
use p3_lookup::{Count, InteractionBuilder};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;
use p3_uni_stark::SubAirBuilder;

use crate::blake3_trace::{BUS_WORDS, Compression, fill_row};
use crate::blind::{self, RING_MAIN, RING_PRE, RingValues};
use crate::config::{MIN_TABLE_HEIGHT, Val};

pub const CUBE_BUS: &str = "cube";
pub const BLAKE3_BUS: &str = "blake3";
pub const KECCAK_BUS: &str = "keccak";
/// Keccak bus tuple: 25 input lanes then 25 output lanes, four 16-bit limbs each.
pub const KECCAK_BUS_WIDTH: usize = 2 * 25 * U64_LIMBS;
/// Blake3 table: upstream columns, then the `used` multiplicity.
pub const BLAKE3_TABLE_WIDTH: usize = NUM_BLAKE3_COLS + 1;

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

/// Upstream `Blake3Air` plus a boolean `used` column; each used row sends its 44 words.
#[derive(Clone, Debug)]
pub struct Blake3Table {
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

/// Benchmark filler: `out[i] = in[i]^2 * in[i+1]`, every constraint degree 3.
#[derive(Clone, Debug)]
pub struct WideAir {
    pub width: usize,
    pub height: usize,
}

#[derive(Clone, Debug)]
pub enum Table {
    Producer(Producer),
    Consumer(Consumer),
    Blake3(Blake3Table),
    Keccak(KeccakTable),
    Sink(Sink),
    Wide(WideAir),
}

impl Table {
    /// Main width without the ring columns.
    pub const fn inner_width(&self) -> usize {
        match self {
            Self::Producer(_) | Self::Consumer(_) => 2,
            Self::Blake3(_) => BLAKE3_TABLE_WIDTH,
            Self::Keccak(_) => NUM_KECCAK_COLS,
            Self::Sink(s) => s.width,
            Self::Wide(w) => w.width,
        }
    }

    const fn inner_preprocessed_width(&self) -> usize {
        matches!(self, Self::Producer(_) | Self::Sink(_)) as usize
    }

    const fn height(&self) -> usize {
        match self {
            Self::Producer(Producer { height })
            | Self::Consumer(Consumer { height })
            | Self::Blake3(Blake3Table { height })
            | Self::Keccak(KeccakTable { height })
            | Self::Sink(Sink { height, .. })
            | Self::Wide(WideAir { height, .. }) => *height,
        }
    }

    fn inner_preprocessed<F: Field>(&self) -> Option<RowMajorMatrix<F>> {
        match self {
            Self::Producer(p) => Some(RowMajorMatrix::new_col(
                (0..p.height as u64).map(F::from_u64).collect(),
            )),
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
            Self::Blake3(_) => <Blake3Air as BaseAir<F>>::max_constraint_degree(&Blake3Air {}),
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
        vec![]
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
            Self::Blake3(_) => {
                let main = builder.main();
                let local = main.current_slice();
                let cols: &Blake3Cols<AB::Var> = local[..NUM_BLAKE3_COLS].borrow();
                let used = local[NUM_BLAKE3_COLS];
                let mut sub =
                    SubAirBuilder::<AB, Blake3Air, AB::Var>::new(builder, 0..NUM_BLAKE3_COLS);
                Blake3Air {}.eval(&mut sub);
                builder.assert_bool(used);
                // Not `pack_bits_le`: its doubling chain shares subterms, and symbolic passes
                // that walk the tree unshared blow up exponentially on 32 bits.
                let word = |bits: &[AB::Var; 32]| -> AB::Expr {
                    (bits.iter())
                        .enumerate()
                        .map(|(i, &b)| b.into() * AB::Expr::from_u32(1 << i))
                        .sum()
                };
                let fields: Vec<AB::Expr> = cols
                    .chaining_values
                    .iter()
                    .flatten()
                    .chain(cols.inputs.iter())
                    .chain([
                        &cols.counter_low,
                        &cols.counter_hi,
                        &cols.block_len,
                        &cols.flags,
                    ])
                    .chain(cols.outputs.iter().flatten())
                    .map(word)
                    .collect();
                debug_assert_eq!(fields.len(), BUS_WORDS);
                builder.push_interaction(BLAKE3_BUS, fields, Count::bounded(used.into(), 1));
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
            Self::Wide(w) => {
                let main = builder.main();
                let local = main.current_slice();
                let h = w.width / 2;
                for i in 0..h {
                    let a: AB::Expr = local[i].into();
                    let b: AB::Expr = local[(i + 1) % h].into();
                    builder.assert_eq(local[h + i], a.square() * b);
                }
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

    pub fn cells(&self) -> usize {
        self.traces.iter().map(|t| t.width() * t.height()).sum()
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

/// Blake3 table over `inputs` (padded with unused all-zero compressions to `height`) and its
/// sink.
pub fn push_blake3(batch: &mut Batch, inputs: &[Compression], height: usize) {
    assert!(inputs.len() <= height);
    let mut trace = RowMajorMatrix::new(
        Val::zero_vec(height * BLAKE3_TABLE_WIDTH),
        BLAKE3_TABLE_WIDTH,
    );
    let padding = Compression::default();
    let rows = trace.values.as_chunks_mut::<BLAKE3_TABLE_WIDTH>().0;
    for (r, row) in rows.iter_mut().enumerate() {
        let used = r < inputs.len();
        fill_row(row, inputs.get(r).unwrap_or(&padding));
        row[NUM_BLAKE3_COLS] = Val::from_bool(used);
    }
    let sink = inputs
        .iter()
        .flat_map(|c| c.bus_words().map(Val::from_u32))
        .chain(core::iter::repeat_n(
            Val::ZERO,
            (height - inputs.len()) * BUS_WORDS,
        ))
        .collect();
    batch.push(Table::Blake3(Blake3Table { height }), trace);
    push_sink(batch, BLAKE3_BUS, BUS_WORDS, inputs.len(), sink);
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

/// Cube pair, Blake3 table and sink, Keccak table and sink: every toy bus, six tables.
#[cfg(test)]
pub(crate) fn hash_batch() -> Batch {
    use crate::blake3_trace::{CHUNK_END, CHUNK_START, DERIVE_KEY_MATERIAL, IV, KEYED_HASH, ROOT};
    let compressions: Vec<Compression> = (0..5u32)
        .map(|i| Compression {
            cv: if i % 2 == 0 { IV } else { [i; 8] },
            block: core::array::from_fn(|j| i * 1000 + j as u32),
            counter: u64::from(i) << 31,
            block_len: 64 - i,
            flags: [
                CHUNK_START | CHUNK_END | ROOT,
                KEYED_HASH,
                DERIVE_KEY_MATERIAL,
            ][i as usize % 3],
        })
        .collect();
    let mut batch = cube_batch();
    push_blake3(&mut batch, &compressions, 128);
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

    #[test]
    fn hash_tables_prove_and_verify_with_own_inputs() {
        let bytes = prove_and_verify(&hash_batch()).unwrap();
        assert!(bytes > 0);
    }

    #[test]
    fn wrong_blake3_output_in_sink_is_rejected() {
        let mut batch = hash_batch();
        // Sink of the blake3 table (index 3): first output word of the first compression.
        batch.traces[3].values[28] += Val::ONE;
        assert_rejected(&batch);
    }

    #[test]
    fn wrong_keccak_output_in_sink_is_rejected() {
        let mut batch = hash_batch();
        batch.traces[5].values[KECCAK_BUS_WIDTH / 2] += Val::ONE;
        assert_rejected(&batch);
    }

    const CHILD_DIR_ENV: &str = "STARK_TOY_CHILD_DIR";

    /// AC10(a) on the toy batch: the parent re-runs this test binary, whose child rebuilds the
    /// setup and verifies; nothing is shared in memory with the prover.
    #[test]
    fn cross_process_verify() {
        let batch = cube_batch();
        let pvs = vec![vec![]; batch.airs.len()];
        let pd = setup(&PublicConfig::new(), &batch.airs, &batch.heights()).unwrap();
        let cfg = ProverConfig::from_os().unwrap();
        let proof = prove(&cfg, &pd, &batch.airs, &batch.traces, &pvs).unwrap();
        let bytes = crate::wire::encode_proof(&proof, None).unwrap();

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
        let (proof, _) = crate::wire::decode_proof(&bytes, None).unwrap();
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

    #[test]
    fn unused_blake3_row_cannot_be_sent() {
        let mut batch = hash_batch();
        // A padding row flagged as used sends a tuple no sink row receives.
        let w = batch.traces[2].width;
        batch.traces[2].values[100 * w + NUM_BLAKE3_COLS] = Val::ONE;
        assert_rejected(&batch);
    }
}
