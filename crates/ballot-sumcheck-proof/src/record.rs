//! Per-ballot public data the aggregate verifier binds as preprocessed columns. A
//! `BallotRecord` is the canonical word list of every public input the algebraic half of
//! `Prover<WhirPcs>::verify` consumes, in transcript order. `record_len` depends only on
//! `(layout, profile, mode)`, and the byte codec is strict so the aggregator can hash the
//! same bytes on both sides.

use core::ops::Range;

use p3_field::{PrimeCharacteristicRing, PrimeField64};
use wardens_ballot::mode::BallotMode;

use crate::config::{OOD_SAMPLES, Profile};
use crate::field::{F, K};
use crate::pcs::whir;
use crate::statement::ballot::{BALLOT_ZC_DEGREE, ZC_G_DEGREE, ZC_T_S, ZcFShape};
use crate::statement::layout::Layout;
use crate::statement::linmap::log_y;
use crate::wire::{WireK, expected_lengths};

/// Record layout version. Any word-order or count change bumps it; the decoder refuses any
/// other value before the caller reads the words.
pub const RECORD_VERSION: u8 = 0x01;

/// Header size in words: version, profile byte, 8 params-digest words, 8 pkg-digest words,
/// weight, slot. Matches the statement block `Transcript::observe_statement` absorbs.
pub const HEADER_LEN: usize = 20;

/// Number of base-field words per `K` element, canonical (`WireK { a, b }`).
pub const WORDS_PER_K: usize = 2;

/// Number of `h`-claims `build_h_claims` emits: two Points per `(ZC-G, SC-SUM, ZC-T)` plus
/// the HT MultiPrefix for `S`.
///
/// Kill-test semantics: when a ballot relation is disabled through `groups::with_disabled`,
/// `build_claims`/`build_h_claims` still emit every claim slot (the count is fixed by the
/// policy and mode, not by the active set). The prover hands a zero `γ` for each disabled
/// relation, and the verifier reads the same zero; the record's `γ` slot for that claim is
/// zero on both sides, so `verify_algebra`'s `big_c` sum includes a zero contribution and
/// `n_w_claims` / `N_H_CLAIMS` stay correct.
pub const N_H_CLAIMS: usize = 7;

const OFF_VERSION: usize = 0;
const OFF_PROFILE: usize = 1;
const OFF_PARAMS_DIGEST: usize = 2;
const OFF_PKG_DIGEST: usize = 10;
const OFF_WEIGHT: usize = 18;
const OFF_SLOT: usize = 19;

/// Why a byte sequence is not a `BallotRecord`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("record bytes are {got} bytes, expected a multiple of 8")]
    Length { got: usize },
    #[error("record word {at} is not canonical Goldilocks")]
    NonCanonicalWord { at: usize },
    #[error("unsupported record version {got}")]
    Version { got: u64 },
    #[error("record is shorter than the header ({got} words, need {HEADER_LEN})")]
    Truncated { got: usize },
}

/// The record as canonical Goldilocks words, little-endian on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BallotRecord {
    pub words: Vec<u64>,
}

impl BallotRecord {
    /// A zero-filled record of the exact layout length, version word already set; the native
    /// verifier's record builder fills the rest.
    pub fn new_zeroed(total_words: usize) -> Self {
        let mut words = vec![0u64; total_words];
        if let Some(w) = words.get_mut(OFF_VERSION) {
            *w = u64::from(RECORD_VERSION);
        }
        Self { words }
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// Mutable view the builder writes into. The decoder already checked canonicality on
    /// read; a new word written here must stay `< F::ORDER_U64`.
    pub fn words_mut(&mut self) -> &mut [u64] {
        &mut self.words
    }

    /// Writes the aggregator's slot index into the header. The native `verify_record` leaves
    /// this zero and `verify_algebra` never reads it; only the aggregator's digest does.
    pub fn set_slot(&mut self, b: u64) {
        if let Some(w) = self.words.get_mut(OFF_SLOT) {
            *w = b;
        }
    }

    /// Words concatenated little-endian, no header bytes: the first word is
    /// `RECORD_VERSION` padded to u64.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.words.len().saturating_mul(8));
        for w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Strict decoder: the byte count is a multiple of 8, the header fits, every word is
    /// canonical and the version word equals `RECORD_VERSION`. Layout verification (length
    /// against the caller's policy and profile) is the caller's.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecordError> {
        if !bytes.len().is_multiple_of(8) {
            return Err(RecordError::Length { got: bytes.len() });
        }
        let total = bytes.len() / 8;
        if total < HEADER_LEN {
            return Err(RecordError::Truncated { got: total });
        }
        let mut words = Vec::with_capacity(total);
        for (i, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
            let w = u64::from_le_bytes(*chunk);
            if w >= F::ORDER_U64 {
                return Err(RecordError::NonCanonicalWord { at: i });
            }
            words.push(w);
        }
        let ver = words.first().copied().unwrap_or(0);
        if ver != u64::from(RECORD_VERSION) {
            return Err(RecordError::Version { got: ver });
        }
        Ok(Self { words })
    }

    /// Header view with the eight digest words decoded into `&[u64]` slices.
    pub fn header(&self) -> Option<HeaderView<'_>> {
        let ws = &self.words;
        Some(HeaderView {
            version: *ws.get(OFF_VERSION)?,
            profile_byte: *ws.get(OFF_PROFILE)?,
            params_digest: ws.get(OFF_PARAMS_DIGEST..OFF_PKG_DIGEST)?,
            pkg_digest: ws.get(OFF_PKG_DIGEST..OFF_WEIGHT)?,
            weight: *ws.get(OFF_WEIGHT)?,
            slot: *ws.get(OFF_SLOT)?,
        })
    }

    /// Decoded K values in the mask-sums range.
    pub fn mask_sums(&self, layout: &RecordLayout) -> Vec<K> {
        decode_k_range(&self.words, &layout.mask_sums)
    }

    /// Decoded K values of `ρ`.
    pub fn rho(&self, layout: &RecordLayout) -> Vec<K> {
        decode_k_range(&self.words, &layout.rho)
    }

    /// View of one zero-check sumcheck section.
    pub fn sumcheck<'a>(&'a self, slot: &'a SumcheckSlot) -> SumcheckView<'a> {
        SumcheckView {
            words: &self.words,
            slot,
        }
    }

    /// View of the collapse sumcheck section.
    pub fn collapse<'a>(&'a self, layout: &'a RecordLayout) -> CollapseView<'a> {
        CollapseView {
            words: &self.words,
            slot: &layout.collapse,
        }
    }

    /// Per-WHIR-round views in transcript order.
    pub fn whir_rounds<'a>(&'a self, layout: &'a RecordLayout) -> Vec<WhirRoundView<'a>> {
        layout
            .whir
            .rounds
            .iter()
            .map(|slot| WhirRoundView {
                words: &self.words,
                slot,
            })
            .collect()
    }

    /// `K` value at a K-aligned word offset. None if either half is missing.
    pub fn k_at(&self, offset: usize) -> Option<K> {
        let a = *self.words.get(offset)?;
        let b = *self.words.get(offset + 1)?;
        WireK { a, b }.into_k()
    }

    /// `ỹ(ρ)`, the last K word of the record.
    pub fn y_tilde_rho(&self, layout: &RecordLayout) -> Option<K> {
        self.k_at(layout.y_tilde_rho)
    }
}

/// Header fields borrowed from the record's words.
#[derive(Debug)]
pub struct HeaderView<'a> {
    pub version: u64,
    pub profile_byte: u64,
    pub params_digest: &'a [u64],
    pub pkg_digest: &'a [u64],
    pub weight: u64,
    pub slot: u64,
}

/// Offsets and ranges of one sumcheck section. `tau` and `sigma` are `s` `K`-elements each;
/// `round_evals` is `s·(d+1)` `K`-elements; `final_evals` is `n_cols` `K`-elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SumcheckSlot {
    pub tau: Range<usize>,
    pub gamma: usize,
    pub lambda: usize,
    pub initial_claim: usize,
    pub round_evals: Range<usize>,
    pub final_evals: Range<usize>,
    pub g_sigma: usize,
    pub final_value: usize,
    pub sigma: Range<usize>,
}

impl SumcheckSlot {
    /// Byte span of the whole slot, as `start..end` in words.
    pub fn span(&self) -> Range<usize> {
        self.tau.start..self.sigma.end
    }
}

/// The collapse sumcheck carries no `τ`/`λ`/`g(σ)`: it is a plain sum identity whose only
/// record data is its round polynomials and challenges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollapseSlot {
    pub rounds: Range<usize>,
    pub challenges: Range<usize>,
}

/// One WHIR round's offsets. `ood_points` and `ood_answers` are empty in the last round;
/// `gamma` is `None` in the last round. `query_points` holds `queries` base-field words
/// (one word each), `query_values` holds `queries` `K`-elements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhirRoundSlot {
    pub sumcheck_rounds: Range<usize>,
    pub folding_challenges: Range<usize>,
    pub ood_points: Range<usize>,
    pub ood_answers: Range<usize>,
    pub query_points: Range<usize>,
    pub query_values: Range<usize>,
    pub gamma: Option<usize>,
}

/// The WHIR opening's preamble (`β`, initial OOD, `γ_0`), per-round slots and final
/// polynomial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WhirSlots {
    pub beta: usize,
    pub ood0_points: Range<usize>,
    pub ood0_answers: Range<usize>,
    pub gamma0: usize,
    pub rounds: Vec<WhirRoundSlot>,
    pub final_poly: Range<usize>,
}

/// Word-order layout of a `BallotRecord`. A pure function of `(layout, profile, mode)`; the
/// AIR's preprocessed columns and Stage 2's Flock proof consult it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordLayout {
    pub header: Range<usize>,
    pub mask_sums: Range<usize>,
    pub rho: Range<usize>,
    pub zc_f: SumcheckSlot,
    pub zc_p: Option<SumcheckSlot>,
    pub zc_s: SumcheckSlot,
    pub alpha_after_s: usize,
    pub zc_g: SumcheckSlot,
    pub zc_t: SumcheckSlot,
    pub s_before_sum: usize,
    pub sc_sum: SumcheckSlot,
    pub zeta1: Range<usize>,
    pub delta_r: usize,
    pub gamma_m: usize,
    pub gamma_r: usize,
    pub gammas_w: Range<usize>,
    pub gammas_h: Range<usize>,
    pub collapse: CollapseSlot,
    pub p_w_z: usize,
    pub p_r0_z: usize,
    pub p_r1_z: usize,
    pub p_h_z: usize,
    pub whir: WhirSlots,
    pub y_tilde_rho: usize,
    pub total: usize,
    pub n_w_claims: usize,
    pub n_zc: usize,
    pub log_n: usize,
    pub log_y: usize,
}

impl RecordLayout {
    /// Builds the layout from the policy's witness layout, the profile and the mode.
    pub fn new(layout: &Layout, profile: Profile, mode: &BallotMode) -> Self {
        let exp = expected_lengths(layout, mode);
        let log_n = layout.n.trailing_zeros() as usize;
        let fb = layout.v.len.trailing_zeros() as usize;
        let sb = layout.s.len.trailing_zeros() as usize;
        let pb = layout.dif.map(|b| b.len.trailing_zeros() as usize);
        let ly = log_y(layout);
        let shape = ZcFShape::new(mode);
        let n_w = n_w_claims(mode, shape.num_cols());
        let log_group = log_n.saturating_sub(1);

        let mut cur = 0usize;
        let header = push(&mut cur, HEADER_LEN);
        let mask_sums = push(&mut cur, WORDS_PER_K * exp.zero_checks);
        let rho = push(&mut cur, WORDS_PER_K * ly);

        let zc_f = push_sumcheck(&mut cur, fb, BALLOT_ZC_DEGREE, shape.num_cols());
        let zc_p = pb.map(|pbv| push_sumcheck(&mut cur, pbv, BALLOT_ZC_DEGREE, 2));
        let zc_s = push_sumcheck(&mut cur, sb, BALLOT_ZC_DEGREE, 1);
        let alpha_after_s = push_k(&mut cur);
        let zc_g = push_sumcheck(&mut cur, log_group, ZC_G_DEGREE, 4);
        let zc_t = push_sumcheck(&mut cur, ZC_T_S, BALLOT_ZC_DEGREE, 4);
        let s_before_sum = push_k(&mut cur);
        let sc_sum = push_sumcheck(&mut cur, log_group, BALLOT_ZC_DEGREE, 4);

        let zeta1 = push(&mut cur, WORDS_PER_K * log_n);
        let delta_r = push_k(&mut cur);
        let gamma_m = push_k(&mut cur);
        let gamma_r = push_k(&mut cur);
        let gammas_w = push(&mut cur, WORDS_PER_K * n_w);
        let gammas_h = push(&mut cur, WORDS_PER_K * N_H_CLAIMS);

        let collapse = CollapseSlot {
            rounds: push(&mut cur, WORDS_PER_K * 3 * log_n),
            challenges: push(&mut cur, WORDS_PER_K * log_n),
        };
        let p_w_z = push_k(&mut cur);
        let p_r0_z = push_k(&mut cur);
        let p_r1_z = push_k(&mut cur);
        let p_h_z = push_k(&mut cur);

        let whir = push_whir(&mut cur, profile, log_n);

        let y_tilde_rho = push_k(&mut cur);

        Self {
            header,
            mask_sums,
            rho,
            zc_f,
            zc_p,
            zc_s,
            alpha_after_s,
            zc_g,
            zc_t,
            s_before_sum,
            sc_sum,
            zeta1,
            delta_r,
            gamma_m,
            gamma_r,
            gammas_w,
            gammas_h,
            collapse,
            p_w_z,
            p_r0_z,
            p_r1_z,
            p_h_z,
            whir,
            y_tilde_rho,
            total: cur,
            n_w_claims: n_w,
            n_zc: exp.zero_checks,
            log_n,
            log_y: ly,
        }
    }
}

/// Word count of a `BallotRecord` for `(policy, profile)`. Pure function, the only source of
/// record sizing.
pub fn record_len(layout: &Layout, profile: Profile, mode: &BallotMode) -> usize {
    RecordLayout::new(layout, profile, mode).total
}

/// Counts the `w`-claims `build_claims` emits with every kill switch on (the release-mode
/// behaviour): point claims per ZC's column set, two sparse claims per ZC (`g(σ)` and
/// `G_S`), ballot relations and the optional DIF copies.
fn n_w_claims(mode: &BallotMode, n_f_cols: usize) -> usize {
    let mut n = n_f_cols + 1 + 2 + 2 + 4 + 4 + 3 + 3;
    if mode.unique_values {
        let m = mode.num_fields as usize;
        let dif = m.saturating_mul(m.saturating_sub(1)) / 2;
        n += 2 + 2 + dif;
    }
    n
}

fn push(cur: &mut usize, n: usize) -> Range<usize> {
    let start = *cur;
    *cur = cur.saturating_add(n);
    start..*cur
}

fn push_k(cur: &mut usize) -> usize {
    let start = *cur;
    *cur = cur.saturating_add(WORDS_PER_K);
    start
}

fn push_sumcheck(cur: &mut usize, s: usize, d: usize, n_cols: usize) -> SumcheckSlot {
    let tau = push(cur, WORDS_PER_K * s);
    let gamma = push_k(cur);
    let lambda = push_k(cur);
    let initial_claim = push_k(cur);
    let d1 = d.saturating_add(1);
    let round_evals = push(cur, WORDS_PER_K * s.saturating_mul(d1));
    let final_evals = push(cur, WORDS_PER_K * n_cols);
    let g_sigma = push_k(cur);
    let final_value = push_k(cur);
    let sigma = push(cur, WORDS_PER_K * s);
    SumcheckSlot {
        tau,
        gamma,
        lambda,
        initial_claim,
        round_evals,
        final_evals,
        g_sigma,
        final_value,
        sigma,
    }
}

fn push_whir(cur: &mut usize, profile: Profile, log_n: usize) -> WhirSlots {
    let beta = push_k(cur);
    let ood0_points = push(cur, WORDS_PER_K * OOD_SAMPLES);
    let ood0_answers = push(cur, WORDS_PER_K * OOD_SAMPLES);
    let gamma0 = push_k(cur);
    let rds = whir::rounds(&profile, log_n).unwrap_or_default();
    let last = rds.len().saturating_sub(1);
    let mut rounds = Vec::with_capacity(rds.len());
    for (i, rd) in rds.iter().enumerate() {
        let sumcheck_rounds = push(cur, WORDS_PER_K * 3 * rd.k);
        let folding_challenges = push(cur, WORDS_PER_K * rd.k);
        let (ood_points, ood_answers) = if i == last {
            (0..0, 0..0)
        } else {
            (
                push(cur, WORDS_PER_K * OOD_SAMPLES),
                push(cur, WORDS_PER_K * OOD_SAMPLES),
            )
        };
        let query_points = push(cur, rd.queries);
        let query_values = push(cur, WORDS_PER_K * rd.queries);
        let gamma = if i == last { None } else { Some(push_k(cur)) };
        rounds.push(WhirRoundSlot {
            sumcheck_rounds,
            folding_challenges,
            ood_points,
            ood_answers,
            query_points,
            query_values,
            gamma,
        });
    }
    let final_poly = push(cur, WORDS_PER_K * (1usize << profile.log_final_poly_len));
    WhirSlots {
        beta,
        ood0_points,
        ood0_answers,
        gamma0,
        rounds,
        final_poly,
    }
}

/// Decoded `K` element at a `K`-aligned word offset. `from_bytes` guarantees canonicality so
/// this never returns `None` on a record it returned.
fn decode_k(words: &[u64], at: usize) -> Option<K> {
    let a = *words.get(at)?;
    let b = *words.get(at + 1)?;
    WireK { a, b }.into_k()
}

fn decode_k_range(words: &[u64], range: &Range<usize>) -> Vec<K> {
    let mut out = Vec::with_capacity(range.len() / WORDS_PER_K);
    let mut i = range.start;
    while i + 1 < range.end {
        if let Some(k) = decode_k(words, i) {
            out.push(k);
        } else {
            out.push(K::default());
        }
        i = i.saturating_add(WORDS_PER_K);
    }
    out
}

/// Borrowed view of a sumcheck section.
pub struct SumcheckView<'a> {
    words: &'a [u64],
    slot: &'a SumcheckSlot,
}

impl<'a> SumcheckView<'a> {
    pub fn tau(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.tau)
    }
    pub fn gamma(&self) -> Option<K> {
        decode_k(self.words, self.slot.gamma)
    }
    pub fn lambda(&self) -> Option<K> {
        decode_k(self.words, self.slot.lambda)
    }
    pub fn initial_claim(&self) -> Option<K> {
        decode_k(self.words, self.slot.initial_claim)
    }
    pub fn round_evals(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.round_evals)
    }
    pub fn final_evals(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.final_evals)
    }
    pub fn g_sigma(&self) -> Option<K> {
        decode_k(self.words, self.slot.g_sigma)
    }
    pub fn final_value(&self) -> Option<K> {
        decode_k(self.words, self.slot.final_value)
    }
    pub fn sigma(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.sigma)
    }
}

/// Borrowed view of the collapse sumcheck.
pub struct CollapseView<'a> {
    words: &'a [u64],
    slot: &'a CollapseSlot,
}

impl<'a> CollapseView<'a> {
    pub fn rounds(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.rounds)
    }
    pub fn challenges(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.challenges)
    }
}

/// Borrowed view of one WHIR round's record data.
pub struct WhirRoundView<'a> {
    words: &'a [u64],
    slot: &'a WhirRoundSlot,
}

impl<'a> WhirRoundView<'a> {
    pub fn sumcheck_rounds(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.sumcheck_rounds)
    }
    pub fn folding_challenges(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.folding_challenges)
    }
    pub fn ood_points(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.ood_points)
    }
    pub fn ood_answers(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.ood_answers)
    }
    /// Query points `y_q` are base-field elements, one word each.
    pub fn query_points(&self) -> Vec<F> {
        let mut out = Vec::with_capacity(self.slot.query_points.len());
        for i in self.slot.query_points.clone() {
            let w = *self.words.get(i).unwrap_or(&0);
            out.push(F::from_u64(w));
        }
        out
    }
    pub fn query_values(&self) -> Vec<K> {
        decode_k_range(self.words, &self.slot.query_values)
    }
    pub fn gamma(&self) -> Option<K> {
        self.slot.gamma.and_then(|at| decode_k(self.words, at))
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::fixture_with_census;

    use super::*;
    use crate::config::{WHIR_B4, WHIR_W5};

    fn bench_mode() -> BallotMode {
        BallotMode {
            num_fields: 8,
            min_value: 0,
            max_value: 3,
            unique_values: false,
            cost_exponent: 2,
            max_value_sum: 72,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: true,
        }
    }

    fn fixtures() -> Vec<(&'static str, Profile, Layout, BallotMode)> {
        let mode = bench_mode();
        let f5 = fixture_with_census(5, 3, mode, 10, 6, 6, 1);
        let f16 = fixture_with_census(16, 9, mode, 1, 4, 4, 0xD1E);
        vec![
            (
                "nu5-whir-b4",
                WHIR_B4,
                Layout::new(&f5.policy, WHIR_B4).expect("B4 layout"),
                mode,
            ),
            (
                "nu16-whir-w5",
                WHIR_W5,
                Layout::new(&f16.policy, WHIR_W5).expect("W5 layout"),
                mode,
            ),
        ]
    }

    /// Fills `words` past the header with random canonical Goldilocks values; the first
    /// word stays `RECORD_VERSION`. The codec does not depend on the record's meaning.
    fn random_canonical_record(rng: &mut StdRng, total: usize) -> BallotRecord {
        use rand::RngExt;
        let mut rec = BallotRecord::new_zeroed(total);
        for (i, w) in rec.words.iter_mut().enumerate() {
            if i == OFF_VERSION {
                continue;
            }
            *w = rng.random_range(0..F::ORDER_U64);
        }
        rec
    }

    #[test]
    fn roundtrip_synthetic() {
        let mut rng = StdRng::seed_from_u64(0x0DEC_01DE);
        for (label, profile, layout, mode) in fixtures() {
            let total = record_len(&layout, profile, &mode);
            let rec = random_canonical_record(&mut rng, total);
            let bytes = rec.to_bytes();
            assert_eq!(bytes.len(), 8 * total, "{label}: byte length");
            let back = BallotRecord::from_bytes(&bytes).expect(label);
            assert_eq!(back.words, rec.words, "{label}: word equality");
        }
    }

    /// Independent count of the record's word length from the lower-level primitives, then
    /// equal to `record_len` and to the sum of the `RecordLayout` ranges.
    #[test]
    fn record_len_is_a_pure_function() {
        for (label, profile, layout, mode) in fixtures() {
            let rl = RecordLayout::new(&layout, profile, &mode);
            let rl_len = record_len(&layout, profile, &mode);

            let shape = ZcFShape::new(&mode);
            let n_f_cols = shape.num_cols();
            let fb = layout.v.len.trailing_zeros() as usize;
            let sb = layout.s.len.trailing_zeros() as usize;
            let pb = layout.dif.map(|b| b.len.trailing_zeros() as usize);
            let log_n = layout.n.trailing_zeros() as usize;
            let ly = log_y(&layout);
            let exp = expected_lengths(&layout, &mode);
            let log_group = log_n.saturating_sub(1);

            // τ (s K) + σ (s K) + round evals (s·(d+1) K) + final evals (nc K) + five
            // single K values (γ, λ, initial claim, g(σ), final value).
            let sumcheck = |s: usize, d: usize, nc: usize| -> usize {
                WORDS_PER_K * (2 * s + s * (d + 1) + nc + 5)
            };

            let mut w = HEADER_LEN;
            w += WORDS_PER_K * exp.zero_checks;
            w += WORDS_PER_K * ly;
            w += sumcheck(fb, BALLOT_ZC_DEGREE, n_f_cols);
            if let Some(pbv) = pb {
                w += sumcheck(pbv, BALLOT_ZC_DEGREE, 2);
            }
            w += sumcheck(sb, BALLOT_ZC_DEGREE, 1);
            w += WORDS_PER_K;
            w += sumcheck(log_group, ZC_G_DEGREE, 4);
            w += sumcheck(ZC_T_S, BALLOT_ZC_DEGREE, 4);
            w += WORDS_PER_K;
            w += sumcheck(log_group, BALLOT_ZC_DEGREE, 4);
            w += WORDS_PER_K * log_n;
            w += WORDS_PER_K * 3;
            w += WORDS_PER_K * rl.n_w_claims;
            w += WORDS_PER_K * N_H_CLAIMS;
            w += WORDS_PER_K * 3 * log_n;
            w += WORDS_PER_K * log_n;
            w += WORDS_PER_K * 4;
            let rds = whir::rounds(&profile, log_n).unwrap_or_default();
            let last = rds.len().saturating_sub(1);
            w += WORDS_PER_K;
            w += WORDS_PER_K * OOD_SAMPLES;
            w += WORDS_PER_K * OOD_SAMPLES;
            w += WORDS_PER_K;
            for (i, rd) in rds.iter().enumerate() {
                w += WORDS_PER_K * 3 * rd.k;
                w += WORDS_PER_K * rd.k;
                if i != last {
                    w += WORDS_PER_K * OOD_SAMPLES;
                    w += WORDS_PER_K * OOD_SAMPLES;
                }
                w += rd.queries;
                w += WORDS_PER_K * rd.queries;
                if i != last {
                    w += WORDS_PER_K;
                }
            }
            w += WORDS_PER_K * (1usize << profile.log_final_poly_len);
            w += WORDS_PER_K;

            assert_eq!(rl_len, w, "{label}: record_len={rl_len} independent={w}");
            assert_eq!(
                rl.total, w,
                "{label}: layout.total={} independent={w}",
                rl.total
            );
        }
    }

    #[test]
    fn strict_decoder_rejects() {
        let (_, profile, layout, mode) = fixtures().into_iter().next().unwrap();
        let total = record_len(&layout, profile, &mode);
        let mut rng = StdRng::seed_from_u64(0xFACE);
        let rec = random_canonical_record(&mut rng, total);
        let honest = rec.to_bytes();

        // One byte short.
        let short = &honest[..honest.len() - 1];
        assert!(matches!(
            BallotRecord::from_bytes(short),
            Err(RecordError::Length { .. })
        ));

        // One byte long.
        let mut long = honest.clone();
        long.push(0);
        assert!(matches!(
            BallotRecord::from_bytes(&long),
            Err(RecordError::Length { .. })
        ));

        // A trailing word equal to `F::ORDER_U64`.
        let mut non_canon = honest.clone();
        let n = non_canon.len();
        let start = n - 8;
        non_canon[start..].copy_from_slice(&F::ORDER_U64.to_le_bytes());
        assert!(matches!(
            BallotRecord::from_bytes(&non_canon),
            Err(RecordError::NonCanonicalWord { .. })
        ));

        // A trailing word of `u64::MAX`.
        let mut non_canon_max = honest.clone();
        non_canon_max[start..].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            BallotRecord::from_bytes(&non_canon_max),
            Err(RecordError::NonCanonicalWord { .. })
        ));

        // Wrong version (`RECORD_VERSION + 1`, canonical).
        let mut wrong_ver = honest.clone();
        wrong_ver[..8].copy_from_slice(&u64::from(RECORD_VERSION + 1).to_le_bytes());
        assert!(matches!(
            BallotRecord::from_bytes(&wrong_ver),
            Err(RecordError::Version { .. })
        ));

        // Truncated below the header length.
        let tiny: Vec<u8> = vec![0u8; 8 * (HEADER_LEN - 1)];
        assert!(matches!(
            BallotRecord::from_bytes(&tiny),
            Err(RecordError::Truncated { .. })
        ));
    }

    /// Every `RecordLayout` range is disjoint from the others and their union covers
    /// `0..total` exactly once.
    #[test]
    fn accessor_ranges_do_not_overlap_and_cover() {
        for (label, profile, layout, mode) in fixtures() {
            let rl = RecordLayout::new(&layout, profile, &mode);
            let mut spans: Vec<Range<usize>> = Vec::new();

            let k_span = |at: usize| at..at.saturating_add(WORDS_PER_K);
            spans.push(rl.header.clone());
            spans.push(rl.mask_sums.clone());
            spans.push(rl.rho.clone());
            for slot in core::iter::once(&rl.zc_f)
                .chain(rl.zc_p.as_ref())
                .chain(core::iter::once(&rl.zc_s))
            {
                spans.push(slot.span());
            }
            spans.push(k_span(rl.alpha_after_s));
            spans.push(rl.zc_g.span());
            spans.push(rl.zc_t.span());
            spans.push(k_span(rl.s_before_sum));
            spans.push(rl.sc_sum.span());
            spans.push(rl.zeta1.clone());
            spans.push(k_span(rl.delta_r));
            spans.push(k_span(rl.gamma_m));
            spans.push(k_span(rl.gamma_r));
            spans.push(rl.gammas_w.clone());
            spans.push(rl.gammas_h.clone());
            spans.push(rl.collapse.rounds.clone());
            spans.push(rl.collapse.challenges.clone());
            spans.push(k_span(rl.p_w_z));
            spans.push(k_span(rl.p_r0_z));
            spans.push(k_span(rl.p_r1_z));
            spans.push(k_span(rl.p_h_z));
            spans.push(k_span(rl.whir.beta));
            spans.push(rl.whir.ood0_points.clone());
            spans.push(rl.whir.ood0_answers.clone());
            spans.push(k_span(rl.whir.gamma0));
            for rd in &rl.whir.rounds {
                spans.push(rd.sumcheck_rounds.clone());
                spans.push(rd.folding_challenges.clone());
                if !rd.ood_points.is_empty() {
                    spans.push(rd.ood_points.clone());
                }
                if !rd.ood_answers.is_empty() {
                    spans.push(rd.ood_answers.clone());
                }
                spans.push(rd.query_points.clone());
                spans.push(rd.query_values.clone());
                if let Some(g) = rd.gamma {
                    spans.push(k_span(g));
                }
            }
            spans.push(rl.whir.final_poly.clone());
            spans.push(k_span(rl.y_tilde_rho));

            spans.sort_by_key(|r| r.start);
            let mut cur = 0usize;
            for span in &spans {
                assert_eq!(
                    span.start, cur,
                    "{label}: gap before {span:?} (expected start {cur})"
                );
                assert!(span.end >= span.start, "{label}: invalid span {span:?}");
                cur = span.end;
            }
            assert_eq!(cur, rl.total, "{label}: spans end before total");
        }
    }
}
