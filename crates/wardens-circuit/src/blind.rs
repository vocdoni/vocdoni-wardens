//! Blind lookup ring joining every table (F1). batch-stark publishes each table's LogUp terminal
//! unmasked, so every table also sends a fresh random pair `(rho0, rho1)` on the `blind` bus on
//! row 0 and receives the previous table's pair (ring order = instance order) on row 1. Each
//! terminal is then uniform among vectors summing to zero, which is all a proof reveals.

use p3_air::{BaseAir, WindowAccess};
use p3_batch_stark::{
    BatchProof, BatchShape, BatchVerifierTranscript, CommonData, StarkGenericConfig,
};
use p3_commit::UnivariateStarkPcs;
use p3_field::{ExtensionField, PrimeCharacteristicRing, PrimeField64};
use p3_lookup::{Count, InteractionBuilder, LogUpGadget};
use p3_matrix::dense::RowMajorMatrix;
use zeroize::Zeroizing;

use crate::config::{Challenge, Challenger, Config, ConfigError, Pcs, PublicConfig, Val};
use crate::groups;

pub const BLIND_BUS: &str = "blind";
/// Constraint-group ID of the ring (STATEMENT.md §BLIND).
pub const BLIND_RING: &str = "BLIND-RING";
/// Main columns the ring appends after a table's own: `rho_s0, rho_s1, rho_r0, rho_r1`.
pub const RING_MAIN: usize = 4;
/// Preprocessed columns the ring appends after a table's own: `b_send` (row 0), `b_recv` (row 1).
pub const RING_PRE: usize = 2;
const SEND_ROW: usize = 0;
const RECV_ROW: usize = 1;

/// Sends the table's own pair and receives the previous table's pair on `blind`, each on the
/// single row its preprocessed selector fixes. No other constraint reads the rho columns.
pub fn eval_ring<AB: InteractionBuilder>(b: &mut AB, main_base: usize, pre_base: usize) {
    if !groups::on(BLIND_RING) {
        return;
    }
    let main = b.main();
    let local = main.current_slice();
    let (s0, s1, r0, r1) = (
        local[main_base],
        local[main_base + 1],
        local[main_base + 2],
        local[main_base + 3],
    );
    let pre = b.preprocessed().current_slice();
    let (send, recv) = (pre[pre_base], pre[pre_base + 1]);
    b.push_interaction(BLIND_BUS, [s0, s1], Count::bounded(send.into(), 1));
    b.push_interaction(BLIND_BUS, [r0, r1], -Count::bounded(recv.into(), 1));
}

/// The ring's two preprocessed columns, `b_send` then `b_recv`.
pub fn ring_preprocessed<F: PrimeCharacteristicRing>(height: usize) -> [Vec<F>; 2] {
    [SEND_ROW, RECV_ROW].map(|row| (0..height).map(|r| F::from_bool(r == row)).collect())
}

/// `inner` (a table's own preprocessed trace, if any) with the ring columns appended.
pub fn with_ring_preprocessed<F: PrimeCharacteristicRing + Clone + Send + Sync>(
    inner: Option<RowMajorMatrix<F>>,
    height: usize,
) -> RowMajorMatrix<F> {
    let [send, recv] = ring_preprocessed::<F>(height);
    let inner_width = inner.as_ref().map_or(0, |m| m.width);
    let width = inner_width + RING_PRE;
    let mut values = Vec::with_capacity(height * width);
    for r in 0..height {
        if let Some(m) = &inner {
            values.extend_from_slice(&m.values[r * inner_width..(r + 1) * inner_width]);
        }
        values.push(send[r].clone());
        values.push(recv[r].clone());
    }
    RowMajorMatrix::new(values, width)
}

/// One uniform pair in `[0, p)^2` per table, in ring order. Drawn from OS entropy separately from
/// the proving salts, and zeroized on drop.
pub struct RingValues(Zeroizing<Vec<[u64; 2]>>);

impl RingValues {
    pub fn from_os(tables: usize) -> Result<Self, ConfigError> {
        let draw = || loop {
            let v = getrandom::u64().map_err(ConfigError::Entropy)?;
            if v < Val::ORDER_U64 {
                return Ok(v);
            }
        };
        let mut pairs = Zeroizing::new(Vec::with_capacity(tables));
        for _ in 0..tables {
            pairs.push([draw()?, draw()?]);
        }
        Ok(Self(pairs))
    }

    /// `from_os` drawn from a generator seeded by `config::hedge` (OS bytes mixed with `mix`).
    pub fn hedged(tables: usize, mix: &[u8; 32]) -> Result<Self, ConfigError> {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let seed = Zeroizing::new(crate::config::hedge(mix, 0xB1)?);
        let mut rng = StdRng::from_seed(*seed);
        let mut draw = || loop {
            let v = rng.next_u64();
            if v < Val::ORDER_U64 {
                return v;
            }
        };
        Ok(Self(Zeroizing::new(
            (0..tables).map(|_| [draw(), draw()]).collect(),
        )))
    }

    /// Deterministic pairs, for reproducible tests only.
    #[cfg(test)]
    pub fn seeded(tables: usize, seed: u64) -> Self {
        use rand::rngs::StdRng;
        use rand::{Rng, SeedableRng};
        let mut rng = StdRng::seed_from_u64(seed);
        let mut draw = || loop {
            let v = rng.next_u64();
            if v < Val::ORDER_U64 {
                return v;
            }
        };
        Self(Zeroizing::new(
            (0..tables).map(|_| [draw(), draw()]).collect(),
        ))
    }

    /// Writes table `i`'s own pair on row 0 and table `i-1`'s (mod the table count) on row 1 of
    /// the ring columns starting at `main_base`. Panics if `i` is not a table index.
    pub fn fill(&self, i: usize, trace: &mut RowMajorMatrix<Val>, main_base: usize) {
        let m = self.0.len();
        let (own, prev) = (self.0[i], self.0[(i + m - 1) % m]);
        let w = trace.width;
        let send = SEND_ROW * w + main_base;
        let recv = RECV_ROW * w + main_base + 2;
        for (k, v) in own.into_iter().enumerate() {
            trace.values[send + k] = Val::from_u64(v);
        }
        for (k, v) in prev.into_iter().enumerate() {
            trace.values[recv + k] = Val::from_u64(v);
        }
    }
}

/// Runs `f` with the ring's interactions left out of every AIR on this thread, to show that the
/// leak the ring closes is real.
#[cfg(test)]
pub fn with_ring_disabled<R>(f: impl FnOnce() -> R) -> R {
    groups::with_disabled(&[BLIND_RING], f)
}

/// The LogUp challenges of every instance, `[prefix(bus), beta]` per lookup, replayed from the
/// public data of an accepted proof exactly as `verify_batch` draws them.
pub(crate) fn lookup_challenges<A: BaseAir<Val>>(
    public: &PublicConfig,
    airs: &[A],
    pvs: &[Vec<Val>],
    proof: &BatchProof<Config>,
    common: &CommonData<Config>,
) -> Option<Vec<Vec<Challenge>>> {
    let cfg = public.inner();
    let preprocessed_widths = (0..airs.len())
        .map(|k| {
            (common.preprocessed.as_ref())
                .and_then(|g| g.instances[k].as_ref().map(|m| m.width))
                .unwrap_or(0)
        })
        .collect();
    let shape = BatchShape {
        trace_widths: airs.iter().map(BaseAir::<Val>::width).collect(),
        public_value_counts: pvs.iter().map(Vec::len).collect(),
        preprocessed_widths,
        has_preprocessed_commitment: common.preprocessed.is_some(),
        num_lookup_instances: common.lookups.iter().filter(|l| !l.is_empty()).count(),
        lookup_pow_bits: cfg.lookup_proof_of_work_bits(),
        has_randomization_commitment: <Pcs as UnivariateStarkPcs<Challenge, Challenger>>::ZK,
        ood_pow_bits: cfg.ood_proof_of_work_bits(),
    };
    let mut challenger = cfg.initialise_challenger();
    let mut t = BatchVerifierTranscript::<_, Val, Challenge, _>::new(&mut challenger, shape);
    t.instance_bindings(&proof.degree_bits);
    t.main_phase(proof.commitments.main.clone(), pvs);
    t.preprocessed_phase(common.preprocessed.as_ref().map(|g| g.commitment.clone()));
    let challenges = t.lookup_phase(
        &common.lookups,
        &LogUpGadget::new(),
        proof.lookup_pow_witness,
    );
    // The transcript driver panics if dropped before its pattern completes.
    t.abort();
    challenges.ok()
}

/// Whether the ring hides the terminals of an accepted proof: false when the shared combiner
/// `beta` lies in `F_p` (probability about 2^-64), or when no challenge can be replayed.
pub fn ring_hides<A: BaseAir<Val>>(
    airs: &[A],
    pvs: &[Vec<Val>],
    proof: &BatchProof<Config>,
    common: &CommonData<Config>,
) -> bool {
    ring_hides_with(&PublicConfig::new(), airs, pvs, proof, common)
}

/// `ring_hides` for a proof under `cfg`'s profile, whose lookup grinding the replay follows.
pub fn ring_hides_with<A: BaseAir<Val>>(
    cfg: &PublicConfig,
    airs: &[A],
    pvs: &[Vec<Val>],
    proof: &BatchProof<Config>,
    common: &CommonData<Config>,
) -> bool {
    let challenges = lookup_challenges(cfg, airs, pvs, proof, common);
    let beta = challenges
        .as_ref()
        .and_then(|c| c.iter().find_map(|i| i.get(1)));
    beta.is_some_and(|b| !in_base_field(b))
}

/// With `beta` in `F_p`, `beta·rho0 + rho1` stays in `F_p`, so the masks are not uniform.
fn in_base_field(beta: &Challenge) -> bool {
    #[cfg(test)]
    if FORCED_BASE_FIELD.with(|n| n.get().checked_sub(1).map(|k| n.set(k)).is_some()) {
        return true;
    }
    ExtensionField::<Val>::is_in_basefield(beta)
}

#[cfg(test)]
thread_local! {
    static FORCED_BASE_FIELD: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Runs `f` with the next `times` beta checks on this thread reporting a base-field `beta`,
/// which no real transcript can be made to produce. Returns `f`'s result and the unused checks.
#[cfg(test)]
pub(crate) fn with_base_field_beta<R>(times: usize, f: impl FnOnce() -> R) -> (R, usize) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            FORCED_BASE_FIELD.with(|n| n.set(0));
        }
    }
    let _reset = Reset;
    FORCED_BASE_FIELD.with(|n| n.set(times));
    let r = f();
    (r, FORCED_BASE_FIELD.with(|n| n.get()))
}

/// The terminal instance `i` would publish without its `blind` lookups: what an observer who
/// knows or guesses the witness recomputes from the proof's public challenges.
#[cfg(any(test, feature = "test-utils"))]
pub fn unmasked_terminal<A>(
    airs: &[A],
    i: usize,
    traces: &[RowMajorMatrix<Val>],
    pvs: &[Vec<Val>],
    proof: &BatchProof<Config>,
    common: &CommonData<Config>,
) -> Option<Challenge>
where
    A: BaseAir<Val>,
{
    unmasked_terminal_with(&PublicConfig::new(), airs, i, traces, pvs, proof, common)
}

/// `unmasked_terminal` for a proof under `cfg`'s profile.
#[cfg(any(test, feature = "test-utils"))]
pub fn unmasked_terminal_with<A>(
    cfg: &PublicConfig,
    airs: &[A],
    i: usize,
    traces: &[RowMajorMatrix<Val>],
    pvs: &[Vec<Val>],
    proof: &BatchProof<Config>,
    common: &CommonData<Config>,
) -> Option<Challenge>
where
    A: BaseAir<Val>,
{
    use p3_lookup::{Kind, LookupProtocol};

    let challenges = lookup_challenges(cfg, airs, pvs, proof, common)?;
    let blind = Kind::Global(BLIND_BUS.into());
    let mut lookups = Vec::new();
    let mut pairs = Vec::new();
    for l in common.lookups.get(i)?.iter().filter(|l| l.kind != blind) {
        let mut l = l.clone();
        pairs.extend_from_slice(challenges.get(i)?.get(2 * l.column..2 * l.column + 2)?);
        l.column = lookups.len();
        lookups.push(l);
    }
    let pre = BaseAir::<Val>::preprocessed_trace(airs.get(i)?);
    let (_, terminal) = LogUpGadget::new().generate_permutation::<Val, Challenge>(
        traces.get(i)?,
        &pre,
        pvs.get(i)?,
        &lookups,
        &pairs,
    );
    terminal.map(|t| t.0)
}

#[cfg(test)]
mod tests {
    use p3_batch_stark::{BatchProof, ProverData};
    use p3_commit::UnivariateStarkPcs;
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use crate::config::{
        Challenge, Challenger, Config, Pcs, Profile, ProverConfig, PublicConfig,
        config_with_codewords,
    };
    use crate::stark::{StarkError, prove, setup, verify};
    use crate::toy::{Batch, Producer, Sink, Table, hash_batch};

    // A non-hiding PCS would make the ring pointless: the columns themselves would leak.
    const _: () = assert!(<Pcs as UnivariateStarkPcs<Challenge, Challenger>>::ZK);

    struct Proved {
        pd: ProverData<Config>,
        proof: BatchProof<Config>,
        pvs: Vec<Vec<Val>>,
    }

    fn prove_batch(batch: &Batch, cfg: &ProverConfig) -> Result<Proved, StarkError> {
        let heights = batch.heights();
        let pvs = vec![vec![]; batch.airs.len()];
        let pd = setup(&PublicConfig::new(), &batch.airs, &heights)?;
        let proof = prove(cfg, &pd, &batch.airs, &batch.traces, &pvs)?;
        let vd = setup(&PublicConfig::new(), &batch.airs, &heights)?;
        verify(
            &PublicConfig::new(),
            &vd.common,
            &batch.airs,
            &heights,
            &proof,
            &pvs,
        )?;
        Ok(Proved { pd, proof, pvs })
    }

    fn ringed(rho: &RingValues) -> Batch {
        let mut batch = hash_batch();
        batch.fill_ring(rho);
        batch
    }

    fn terminals(p: &BatchProof<Config>) -> Vec<Option<Challenge>> {
        p.lookup_terminals.iter().map(|t| t.map(|t| t.0)).collect()
    }

    /// A profile with lookup and OOD grinding proves, replays its ring and verifies under its own
    /// public config; the ballot's refuses the proof, so the grinds are enforced.
    #[test]
    fn profile_grinds_are_enforced() {
        let profile = Profile {
            lookup_pow: 6,
            ood_pow: 5,
            ..Profile::BALLOT
        }
        .checked();
        let (own, ballot) = (PublicConfig::with(&profile), PublicConfig::new());
        let batch = ringed(&RingValues::from_os(hash_batch().airs.len()).unwrap());
        let heights = batch.heights();
        let pvs = vec![vec![]; batch.airs.len()];
        let pd = setup(&own, &batch.airs, &heights).unwrap();
        let cfg = ProverConfig::from_os_with(&profile).unwrap();
        let proof = prove(&cfg, &pd, &batch.airs, &batch.traces, &pvs).unwrap();
        let check = |c: &PublicConfig| verify(c, &pd.common, &batch.airs, &heights, &proof, &pvs);
        check(&own).unwrap();
        assert!(ring_hides_with(&own, &batch.airs, &pvs, &proof, &pd.common));
        assert!(matches!(check(&ballot), Err(StarkError::Verify(_))));
        assert!(!ring_hides(&batch.airs, &pvs, &proof, &pd.common));
    }

    #[test]
    fn ac9a_terminals_and_bytes_differ() {
        let batch = hash_batch();
        let m = batch.airs.len();
        let [a, b] = [0, 1].map(|_| {
            let batch = ringed(&RingValues::from_os(m).unwrap());
            prove_batch(&batch, &ProverConfig::from_os().unwrap()).unwrap()
        });
        let (ta, tb) = (terminals(&a.proof), terminals(&b.proof));
        assert_eq!(ta.len(), m);
        for (x, y) in ta.iter().zip(&tb) {
            assert!(x.is_some() && y.is_some(), "a table is outside the ring");
            assert_ne!(x, y);
        }
        let bytes = |p: &Proved| postcard::to_allocvec(&p.proof).unwrap();
        assert_ne!(bytes(&a), bytes(&b));
    }

    #[test]
    fn ac9b_ring_masks_terminal() {
        let batch = ringed(&RingValues::seeded(hash_batch().airs.len(), 5));
        let on = prove_batch(&batch, &ProverConfig::seeded(1)).unwrap();
        for i in 0..batch.airs.len() {
            let unmasked = unmasked_terminal(
                &batch.airs,
                i,
                &batch.traces,
                &on.pvs,
                &on.proof,
                &on.pd.common,
            );
            assert!(unmasked.is_some(), "table {i} has no data bus");
            assert_ne!(unmasked, terminals(&on.proof)[i], "table {i}");
        }

        // Ring off, rho zero: every terminal is recomputable from public challenges.
        let batch = hash_batch();
        with_ring_disabled(|| {
            let off = prove_batch(&batch, &ProverConfig::seeded(1)).unwrap();
            for i in 0..batch.airs.len() {
                let unmasked = unmasked_terminal(
                    &batch.airs,
                    i,
                    &batch.traces,
                    &off.pvs,
                    &off.proof,
                    &off.pd.common,
                );
                assert!(unmasked.is_some(), "table {i}");
                assert_eq!(unmasked, terminals(&off.proof)[i], "table {i}");
            }
        });
    }

    /// A cube message is sent but never received on `cube`; a `blind` receive of the same tuple
    /// stands in for it and the terminal sum must not balance.
    #[test]
    fn neg_blind_ring_cannot_balance_data() {
        let height = 128;
        let tuples: Vec<Val> = (0..height as u64)
            .flat_map(|x| {
                let v = Val::from_u64(x);
                [v, v * v * v]
            })
            .collect();
        let mut batch = Batch {
            airs: vec![],
            traces: vec![],
        };
        batch.push(
            Table::Producer(Producer { height }),
            RowMajorMatrix::new(tuples.clone(), 2),
        );
        batch.push(
            Table::Sink(Sink {
                bus: BLIND_BUS,
                width: 2,
                height,
                used: height,
            }),
            RowMajorMatrix::new(tuples, 2),
        );
        batch.fill_ring(&RingValues::from_os(2).unwrap());
        match prove_batch(&batch, &ProverConfig::from_os().unwrap()) {
            Err(StarkError::Verify(e)) => assert!(e.contains("TerminalSumNonZero"), "{e}"),
            Err(e) => panic!("rejected for another reason: {e}"),
            Ok(_) => panic!("a blind receive balanced a cube send"),
        }
    }

    #[test]
    fn ac9d_hiding_required() {
        let batch = ringed(&RingValues::from_os(hash_batch().airs.len()).unwrap());
        match prove_batch(&batch, &config_with_codewords(1)) {
            Err(StarkError::Prove(e)) => assert!(e.contains("InsufficientRandomCodewords"), "{e}"),
            Err(e) => panic!("rejected for another reason: {e}"),
            Ok(_) => panic!("proved with one random codeword"),
        }
    }

    #[test]
    fn base_field_beta_is_detected() {
        assert!(in_base_field(&Challenge::from(Val::from_u64(5))));
        assert!(in_base_field(&Challenge::ZERO));
        let ext = Challenge::new([Val::ONE, Val::TWO]);
        assert!(!in_base_field(&ext));
        let (forced, left) = with_base_field_beta(1, || in_base_field(&ext));
        assert!(forced && left == 0);
        assert!(!in_base_field(&ext));
    }

    #[test]
    fn hedged_ring_values_are_canonical_and_fresh() {
        let mix = [7u8; 32];
        let (a, b) = (
            RingValues::hedged(4, &mix).unwrap(),
            RingValues::hedged(4, &mix).unwrap(),
        );
        assert_eq!(a.0.len(), 4);
        assert!(
            a.0.iter()
                .chain(b.0.iter())
                .flatten()
                .all(|&v| v < Val::ORDER_U64)
        );
        assert_ne!(*a.0, *b.0, "fresh OS bytes enter every draw");
    }

    #[test]
    fn ring_values_are_canonical_and_fill_the_ring() {
        let rho = RingValues::seeded(3, 9);
        let mut t = RowMajorMatrix::new(Val::zero_vec(128 * 5), 5);
        rho.fill(0, &mut t, 1);
        let row = |r: usize| t.values[r * 5..(r + 1) * 5].to_vec();
        let own = rho.0[0].map(Val::from_u64);
        let prev = rho.0[2].map(Val::from_u64);
        assert_eq!(row(0), [Val::ZERO, own[0], own[1], Val::ZERO, Val::ZERO]);
        assert_eq!(row(1), [Val::ZERO, Val::ZERO, Val::ZERO, prev[0], prev[1]]);
        assert!(rho.0.iter().flatten().all(|&v| v < Val::ORDER_U64));
        assert!((2..128).all(|r| row(r).iter().all(|v| *v == Val::ZERO)));
    }
}
