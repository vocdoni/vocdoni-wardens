//! `Prover<P>::{new, with_profile, prove}` for any PCS backend `P`, with `SumcheckProver`
//! the FRI default (STATEMENT.md "API"). The prover runs ZC-F, ZC-P (when `unique`) and
//! ZC-S on the ballot blocks of `w`, binds every block and mask evaluation through U-LIN
//! and the Aurora `(q, g)` decomposition, and opens three PCS rounds at `ζ` (STATEMENT.md
//! "Checks and U-LIN"). Transcript order follows
//! STATEMENT.md "Transcript": `commit_1`, mask sums, `ρ`, then per ZC its τ/γ/λ and rounds
//! (final evals absorbed after), then `ζ_1`, `δ_R`, `γ_M`, the per-claim `γ_m`, `commit_3`,
//! `ζ`.

use std::marker::PhantomData;
use std::sync::Arc;

use crate::ballot::{
    BALLOT_ZC_DEGREE, BallotMasks, ZC_T_S, ZcFShape, fill_ballot_blocks, fill_ballot_masks,
    fill_random_pads, zc_f_act, zc_f_closure, zc_p_act, zc_p_closure, zc_s_act, zc_s_closure,
};
use crate::claims::{
    ZcRecord, build_claims, mask_k_offsets, zc_f_column_blocks, zc_p_column_blocks,
    zc_s_column_blocks,
};
use crate::config::{B16, Profile};
use crate::field::{F, K, fp_to_f, i8_to_f};
use crate::layout::{Block, Layout, LayoutError};
use crate::linear::{c_over_n, e_w_coeffs, qg_decomposition};
use crate::linmap::{log_y, tabulate_m_rho, y_tilde_at};
use crate::lookup::{TABLE_LEN, invert_denominators, table as lookup_table};
use crate::mle::{inv_mobius, mobius};
use crate::pcs::fri::FriPcs;
use crate::pcs::merkle::{fold_table, round_poly};
use crate::pcs::{Pcs, PcsError, Point};
use crate::transcript::Transcript;
use crate::wire::{Binding, Proof, WireError, WireK, WireZeroCheck, decode_proof, encode_proof};
use crate::witness::{WitnessError, check_witness};
use crate::zerocheck;
use p3_field::{Field, PrimeCharacteristicRing};
use rand::SeedableRng;
use rand::rngs::StdRng;
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::public::public_values;
use wardens_crypto::hash::h_secret;
use wardens_crypto::lattice::{D, Matrix, RANK};
use wardens_protocol::package::{Package, PackageWitness, pkg_digest};
use wardens_protocol::tags;
use zeroize::Zeroizing;

/// Milliseconds per phase of one proof (STATEMENT.md "API").
#[derive(Clone, Copy, Debug, Default)]
pub struct ProvePhases {
    pub witness_ms: f64,
    pub commit_ms: f64,
    pub sumcheck_ms: f64,
    pub open_ms: f64,
}

impl ProvePhases {
    pub fn json(&self, proof_bytes: usize, layout: &Layout) -> String {
        let total = self.witness_ms + self.commit_ms + self.sumcheck_ms + self.open_ms;
        format!(
            "{{\"nu\":{},\"theta\":{},\"n\":{},\"L\":{},\"witness_ms\":{:.1},\"commit_ms\":{:.1},\
             \"sumcheck_ms\":{:.1},\"open_ms\":{:.1},\"total_ms\":{:.1},\"proof_bytes\":{}}}",
            layout.nu,
            layout.theta,
            layout.n_fields,
            layout.lanes,
            self.witness_ms,
            self.commit_ms,
            self.sumcheck_ms,
            self.open_ms,
            total,
            proof_bytes
        )
    }
}

/// Sumcheck prover over the PCS backend `P`: validated policy, cached matrix and layout,
/// chosen profile (which must name `P::BACKEND`).
pub struct Prover<P: Pcs> {
    pub params: StarkElectionParams,
    pub matrix: Arc<Matrix>,
    pub layout: Layout,
    pub profile: Profile,
    _pcs: PhantomData<P>,
}

/// The default prover: p3's FRI (STATEMENT.md "PCS backends").
pub type SumcheckProver = Prover<FriPcs>;

/// Why no proof was produced (carries no witness value).
#[derive(Debug, thiserror::Error)]
pub enum ProveError {
    #[error(transparent)]
    Witness(#[from] WitnessError),
    #[error(transparent)]
    Layout(#[from] LayoutError),
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Pcs(#[from] PcsError),
    #[error("policy: {0}")]
    Policy(String),
    #[error("setup: {0}")]
    Setup(String),
    #[error("U-LIN identity on the honest witness: {0}")]
    Ulin(&'static str),
    #[error("entropy: {0}")]
    Entropy(String),
}

/// Why a proof is rejected.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error(transparent)]
    Wire(#[from] WireError),
    #[error(transparent)]
    Layout(#[from] LayoutError),
    #[error(transparent)]
    Pcs(#[from] PcsError),
    #[error("policy: {0}")]
    Policy(String),
    #[error("U-LIN identity failed at ζ")]
    IdentityFailed,
    #[error("commit bytes do not decode")]
    CommitDecode,
    #[error("zero-check {0} rejected the proof")]
    ZeroCheck(&'static str),
}

// Test-only hook that lets a unit test mutate `w_vec` after the ballot blocks are filled,
// so negative tests can reach the proof body (STATEMENT.md "Tests"). Absent in
// non-test builds; matches `wardens_circuit::groups::with_disabled`'s shape.
#[cfg(test)]
type TamperFn = Box<dyn Fn(&mut [F], &Layout)>;
#[cfg(test)]
thread_local! {
    static TAMPER: core::cell::RefCell<Option<TamperFn>> =
        const { core::cell::RefCell::new(None) };
    static H_TAMPER: core::cell::RefCell<Option<TamperFn>> =
        const { core::cell::RefCell::new(None) };
    static QG_SHIFT: core::cell::RefCell<K> = const { core::cell::RefCell::new(K::ZERO) };
}

#[cfg(test)]
pub fn with_tamper<R>(f_t: TamperFn, body: impl FnOnce() -> R) -> R {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            TAMPER.with(|c| *c.borrow_mut() = None);
        }
    }
    TAMPER.with(|c| *c.borrow_mut() = Some(f_t));
    let _g = Guard;
    body()
}

/// Runs `body` with a tamper hook that lets a test mutate `h_0` and `h_1` after the honest
/// fill and before commit_2 (STATEMENT.md "Tests"). The hook receives one slice, with
/// `h_0` in the first half and `h_1` in the second.
#[cfg(test)]
pub fn with_h_tamper<R>(f_t: TamperFn, body: impl FnOnce() -> R) -> R {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            H_TAMPER.with(|c| *c.borrow_mut() = None);
        }
    }
    H_TAMPER.with(|c| *c.borrow_mut() = Some(f_t));
    let _g = Guard;
    body()
}

#[cfg(test)]
fn apply_tamper(w_vec: &mut [F], layout: &Layout) {
    TAMPER.with(|c| {
        if let Some(ref f) = *c.borrow() {
            f(w_vec, layout);
        }
    });
}
#[cfg(not(test))]
fn apply_tamper(_w_vec: &mut [F], _layout: &Layout) {}

/// Runs `body` with `c` shifted by `delta` on both the prover transcript and the proof wire;
/// simulates the F1 degree attack so the U-LIN-DEG gate's negative and kill tests isolate
/// `s(ζ) = ζ²·g(ζ) − c·Z_H(ζ)` (STATEMENT.md "Checks" §U-LIN).
#[cfg(test)]
pub fn with_qg_shift<R>(delta: K, body: impl FnOnce() -> R) -> R {
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            QG_SHIFT.with(|c| *c.borrow_mut() = K::ZERO);
        }
    }
    QG_SHIFT.with(|c| *c.borrow_mut() = delta);
    let _g = Guard;
    body()
}

#[cfg(test)]
fn apply_qg_shift(c: K) -> K {
    c + QG_SHIFT.with(|d| *d.borrow())
}

#[cfg(not(test))]
fn apply_qg_shift(c: K) -> K {
    c
}

#[cfg(test)]
fn apply_h_tamper(h_vec: &mut [F], layout: &Layout) {
    H_TAMPER.with(|c| {
        if let Some(ref f) = *c.borrow() {
            f(h_vec, layout);
        }
    });
}
#[cfg(not(test))]
fn apply_h_tamper(_h_vec: &mut [F], _layout: &Layout) {}

impl<P: Pcs> Prover<P> {
    /// The backend's `B16` profile, the STARK's own FRI dial (STATEMENT.md "Profiles").
    pub fn new(params: StarkElectionParams) -> Result<Self, ProveError> {
        let profile = crate::config::ALL_PROFILES
            .into_iter()
            .find(|p| p.backend == P::BACKEND && p.name == B16.name)
            .unwrap_or(B16);
        Self::with_profile(params, profile)
    }

    pub fn with_profile(params: StarkElectionParams, profile: Profile) -> Result<Self, ProveError> {
        if profile.backend != P::BACKEND {
            return Err(ProveError::Pcs(PcsError::Backend {
                expected: profile.backend,
                got: P::BACKEND,
            }));
        }
        params
            .validate()
            .map_err(|e| ProveError::Policy(e.to_string()))?;
        let matrix = Arc::new(
            Matrix::for_election(&params.wardens.election_id)
                .map_err(|e| ProveError::Setup(e.to_string()))?,
        );
        let layout = Layout::new(&params, profile)?;
        Ok(Self {
            params,
            matrix,
            layout,
            profile,
            _pcs: PhantomData,
        })
    }

    pub fn prove(
        &self,
        pkg: &Package,
        w: &PackageWitness,
        weight: u64,
    ) -> Result<Vec<u8>, ProveError> {
        let votes = check_witness(&self.params, &self.matrix, pkg, w, weight)?;
        let big_n = self.layout.n;
        let log_n = big_n.trailing_zeros() as usize;

        // Hedge: OS entropy mixed with the witness secrets (seeds and Shamir coefficients)
        // and the public package digest and nonce through `h_secret`, as the STARK's
        // `ballot-hedge`, so a weak OS RNG alone does not expose the masks (STATEMENT.md
        // "Zero knowledge"). Every secret buffer is zeroized on drop.
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(seed.as_mut()).map_err(|e| ProveError::Entropy(e.to_string()))?;
        let mut secret: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
        for s in &w.seeds {
            secret.extend_from_slice(s.as_ref());
        }
        for poly in &w.coeffs {
            for c in poly.iter() {
                secret.extend_from_slice(&c.value().to_le_bytes());
            }
        }
        let digest = pkg_digest(&pkg.to_bytes());
        let mix = Zeroizing::new(h_secret(
            tags::hash::SUMCHECK_HEDGE,
            &[seed.as_slice(), &secret, digest.as_slice(), &w.nonce],
        ));
        let mut rng = StdRng::from_seed(*mix);
        let mmcs_seed = Zeroizing::new(h_secret(
            tags::hash::SUMCHECK_HEDGE,
            &[b"mmcs", mix.as_slice()],
        ));

        // Fill w: R, A, ballot blocks, Libra masks (G), random pads inside the ballot
        // extent, PADW and the inter-block gaps outside the ballot extent.
        let mut w_vec: Vec<F> = vec![F::ZERO; big_n];
        fill_r(&self.layout, w, &mut w_vec);
        fill_a(&self.layout, w, &mut w_vec);
        fill_ballot_blocks(&self.layout, &self.params.mode, weight, &votes, &mut w_vec).map_err(
            |e| {
                ProveError::Ulin(match e {
                    crate::ballot::BallotFillError::VoteCount => "vote count mismatch",
                })
            },
        )?;
        let masks = fill_ballot_masks(&self.layout, &self.params.mode, log_n, &mut rng, &mut w_vec);
        fill_random_pads(&self.layout, &self.params.mode, log_n, &mut rng, &mut w_vec);
        // MU multiplicities (STATEMENT.md "Checks"). Fills live entries from R's coefficients;
        // unused slots stay random so the block MLE is masked on every reveal.
        fill_mu_from_r(&self.layout, &mut w_vec)?;
        fill_padw(&self.layout, &mut rng, &mut w_vec);
        apply_tamper(&mut w_vec, &self.layout);

        // Uniform R mask = R_0 + u·R_1, two base columns.
        let mut r0_vec: Vec<F> = Vec::with_capacity(big_n);
        let mut r1_vec: Vec<F> = Vec::with_capacity(big_n);
        use rand::RngExt;
        for _ in 0..big_n {
            r0_vec.push(rng.random::<F>());
            r1_vec.push(rng.random::<F>());
        }

        // Round 1: commit (w, R_0, R_1).
        let pcs = P::new(self.profile, *mmcs_seed);
        let (commit_w, pd_w) = pcs.commit(&[&w_vec, &r0_vec, &r1_vec])?;

        // Transcript: domain, version, public values, commit_1.
        let mut tp = Transcript::new(self.profile);
        let pv = public_values(&self.params, pkg, weight)
            .map_err(|e| ProveError::Policy(e.to_string()))?;
        for v in &pv {
            tp.observe_u64(*v);
        }
        tp.observe_commitment(&commit_w);

        // Absorb all five mask sums (STATEMENT.md "Transcript"): F, (P), S, L, T.
        let g_s_f = masks.zc_f.sum();
        let g_s_p = masks.zc_p.as_ref().map(|m| m.sum());
        let g_s_s = masks.zc_s.sum();
        let g_s_l = masks.zc_l.sum();
        let g_s_t = masks.zc_t.sum();
        tp.observe_k(g_s_f);
        if let Some(gs) = g_s_p {
            tp.observe_k(gs);
        }
        tp.observe_k(g_s_s);
        tp.observe_k(g_s_l);
        tp.observe_k(g_s_t);
        let ly = log_y(&self.layout);
        let rho: Vec<K> = tp.sample_k_vec(ly);

        // Run the three ballot zero-checks (F, (P), S).
        let zc_f_rec = run_zc_f(&self.layout, &self.params.mode, &masks, &w_vec, &mut tp)?;
        let zc_p_rec = run_zc_p(&self.layout, &self.params.mode, &masks, &w_vec, &mut tp)?;
        let zc_s_rec = run_zc_s(&self.layout, &self.params.mode, &masks, &w_vec, &mut tp)?;

        // α comes after the three ballot zero-checks (STATEMENT.md "Transcript"). Then h is
        // computed and committed as round 2.
        let alpha: K = tp.sample_k();
        let (mut h0_vec, mut h1_vec) = build_h_columns(&self.layout, &w_vec, alpha, &mut rng)?;
        {
            // Test-only hook: lets a kill/negative test tamper h before commit_2. The slice is
            // `h_0 || h_1` (concatenation); the index passed is the h index, not the base-pair
            // offset.
            let mut both: Vec<F> = Vec::with_capacity(h0_vec.len() + h1_vec.len());
            both.extend_from_slice(&h0_vec);
            both.extend_from_slice(&h1_vec);
            apply_h_tamper(&mut both, &self.layout);
            h0_vec = both.get(..big_n).unwrap_or(&[]).to_vec();
            h1_vec = both.get(big_n..).unwrap_or(&[]).to_vec();
        }
        let (commit_h, pd_h) = pcs.commit(&[&h0_vec, &h1_vec])?;
        tp.observe_commitment(&commit_h);

        // ZC-L on the full domain, ZC-T on the HT block.
        let zc_l_rec = run_zc_l(
            &self.layout,
            &self.params.mode,
            &masks,
            &w_vec,
            &h0_vec,
            &h1_vec,
            alpha,
            &mut tp,
        )?;
        let zc_t_rec = run_zc_t(
            &self.layout,
            &self.params.mode,
            &masks,
            &w_vec,
            &h0_vec,
            &h1_vec,
            alpha,
            &mut tp,
        )?;

        // ζ_1 and δ_R come after ZC-T (STATEMENT.md "Transcript").
        let zeta1: Vec<K> = tp.sample_k_vec(log_n);
        let r0_at_z1 = crate::mle::evaluate_f_at_k(r0_vec.as_slice(), &zeta1);
        let r1_at_z1 = crate::mle::evaluate_f_at_k(r1_vec.as_slice(), &zeta1);
        let delta_r = r0_at_z1 + k_unit() * r1_at_z1;
        tp.observe_k(delta_r);

        // γ_M for Map(ρ) on w, γ_R for the R-mask Eval claim, then one γ_m per w-claim
        // followed by one γ_m per h-claim.
        let gamma_m: K = tp.sample_k();
        let gamma_r: K = tp.sample_k();
        let zc_f_record = zc_f_rec.as_record();
        let zc_p_record = zc_p_rec.as_ref().map(|r| r.as_record());
        let zc_s_record = zc_s_rec.as_record();
        let zc_l_record = zc_l_rec.as_record();
        let zc_t_record = zc_t_rec.as_record();
        let w_claims = build_claims(
            &self.layout,
            &self.params.mode,
            weight,
            &zc_f_record,
            zc_p_record.as_ref(),
            &zc_s_record,
            &zc_l_record,
            &zc_t_record,
        );
        let h_claims = crate::claims::build_h_claims(&self.layout, &zc_l_record, &zc_t_record);
        let gammas_w: Vec<K> = (0..w_claims.len()).map(|_| tp.sample_k()).collect();
        let gammas_h: Vec<K> = (0..h_claims.len()).map(|_| tp.sample_k()).collect();

        // Build W_w = γ_M·T + Σ γ_m·tab(A_m); W_h = Σ γ_m·tab(B_m); W_R = γ_R·eq(ζ_1, ·).
        let t = tabulate_m_rho(&self.params, &self.matrix, &self.layout, &rho, weight);
        let mut w_w: Vec<K> = t.into_iter().map(|x| x * gamma_m).collect();
        for (gi, c) in gammas_w.iter().zip(w_claims.iter()) {
            let tab = c.tabulate(log_n);
            for (dst, src) in w_w.iter_mut().zip(tab.iter()) {
                *dst += *gi * *src;
            }
        }
        let mut w_h_vec: Vec<K> = vec![K::ZERO; big_n];
        for (gi, c) in gammas_h.iter().zip(h_claims.iter()) {
            let tab = c.tabulate(log_n);
            for (dst, src) in w_h_vec.iter_mut().zip(tab.iter()) {
                *dst += *gi * *src;
            }
        }
        let eq_z1 = crate::mle::eq_table(&zeta1);
        let w_r: Vec<K> = eq_z1.into_iter().map(|x| x * gamma_r).collect();

        // Aurora C = γ_M·ỹ(ρ) + Σ γ_m_w·c_m + Σ γ_m_h·c_m + γ_R·δ_R.
        let mut big_c = gamma_m * y_tilde_at(&self.params, &pv, &rho) + gamma_r * delta_r;
        for (gi, c) in gammas_w.iter().zip(w_claims.iter()) {
            big_c += *gi * c.value();
        }
        for (gi, c) in gammas_h.iter().zip(h_claims.iter()) {
            big_c += *gi * c.value();
        }
        let c_n = c_over_n(big_c, big_n);

        let (opened_round1, opened_round2, binding, pcs_opening) = if P::MULTILINEAR {
            // Collapse sumcheck (STATEMENT.md "Checks" §U-LIN-ML): Σ_x Σ_v W_v(x)·v(x) = C
            // over the five base columns with their batched weights, ending at the point r
            // every column is then opened at. The uniform R in the batch masks the round
            // polynomials; the pads mask the opened values.
            tp.label(b"collapse");
            let u = k_unit();
            let to_k = |v: &[F]| v.iter().copied().map(K::from).collect::<Vec<K>>();
            let mut cols: [Vec<K>; 5] = [
                to_k(&w_vec),
                to_k(&h0_vec),
                to_k(&h1_vec),
                to_k(&r0_vec),
                to_k(&r1_vec),
            ];
            let w_h1: Vec<K> = w_h_vec.iter().map(|x| *x * u).collect();
            let w_r1: Vec<K> = w_r.iter().map(|x| *x * u).collect();
            let mut wts: [Vec<K>; 5] = [w_w, w_h_vec, w_h1, w_r, w_r1];
            let mut r_point: Vec<K> = Vec::with_capacity(log_n);
            let mut rounds_flat: Vec<WireK> = Vec::with_capacity(3 * log_n);
            for _ in 0..log_n {
                let mut h = [K::ZERO; 3];
                for (c, wt) in cols.iter().zip(wts.iter()) {
                    for (acc, v) in h.iter_mut().zip(round_poly(c, wt).iter()) {
                        *acc += *v;
                    }
                }
                for v in h {
                    tp.observe_k(v);
                    rounds_flat.push(WireK::from_k(v));
                }
                let r: K = tp.sample_k();
                for c in cols.iter_mut() {
                    *c = fold_table(c, r);
                }
                for wt in wts.iter_mut() {
                    *wt = fold_table(wt, r);
                }
                r_point.push(r);
            }
            let ev = |i: usize| {
                cols.get(i)
                    .and_then(|c| c.first())
                    .copied()
                    .unwrap_or(K::ZERO)
            };
            let (y_w, y_h0, y_h1, y_r0, y_r1) = (ev(0), ev(1), ev(2), ev(3), ev(4));
            let point = Point::Multilinear(r_point);
            let (opened, pcs_opening) = pcs.open(&[&pd_w, &pd_h], &point, tp.inner())?;
            let flat: Vec<K> = opened.into_iter().flatten().collect();
            if flat != vec![y_w, y_r0, y_r1, y_h0, y_h1] {
                return Err(ProveError::Ulin(
                    "collapse evaluations differ from the opening",
                ));
            }
            (
                [y_w, y_r0, y_r1],
                [y_h0, y_h1],
                Binding::Multilinear { rounds_flat },
                pcs_opening,
            )
        } else {
            let e_ww = e_w_coeffs(&w_w);
            let e_wh = e_w_coeffs(&w_h_vec);
            let e_wr = e_w_coeffs(&w_r);
            let p_w_coeffs_f = mobius(w_vec.as_slice());
            let p_w_coeffs: Vec<K> = p_w_coeffs_f.into_iter().map(K::from).collect();
            let p_r0_coeffs_f = mobius(r0_vec.as_slice());
            let p_r1_coeffs_f = mobius(r1_vec.as_slice());
            let p_r_coeffs: Vec<K> = p_r0_coeffs_f
                .iter()
                .zip(p_r1_coeffs_f.iter())
                .map(|(a, b)| K::from(*a) + k_unit() * K::from(*b))
                .collect();
            let p_h0_coeffs =
                crate::linear::mobius_k(&h0_vec.iter().copied().map(K::from).collect::<Vec<_>>());
            let p_h1_coeffs =
                crate::linear::mobius_k(&h1_vec.iter().copied().map(K::from).collect::<Vec<_>>());
            let p_h_coeffs: Vec<K> = p_h0_coeffs
                .iter()
                .zip(p_h1_coeffs.iter())
                .map(|(a, b)| *a + k_unit() * *b)
                .collect();

            let (q_coeffs, g_coeffs, s_coeffs, c_g) = qg_decomposition(
                &[&e_ww, &e_wh, &e_wr],
                &[&p_w_coeffs, &p_h_coeffs, &p_r_coeffs],
                c_n,
                big_n,
            )
            .ok_or(ProveError::Ulin("qg decomposition failed"))?;
            // Test-only hook: shifts c on both prover and verifier to simulate a g-degree
            // tamper the U-LIN-DEG gate must refuse (STATEMENT.md "Checks" §U-LIN).
            let c_g = apply_qg_shift(c_g);

            // Commit (q_0, q_1, g_0, g_1, s_0, s_1) as six base columns: the hypercube vectors
            // whose Möbius polynomials are the coefficient vectors.
            let (q0_vec, q1_vec) = split_k(&q_coeffs);
            let (g0_vec, g1_vec) = split_k(&g_coeffs);
            let (s0_vec, s1_vec) = split_k(&s_coeffs);
            let q0_hc = inv_mobius(&q0_vec);
            let q1_hc = inv_mobius(&q1_vec);
            let g0_hc = inv_mobius(&g0_vec);
            let g1_hc = inv_mobius(&g1_vec);
            let s0_hc = inv_mobius(&s0_vec);
            let s1_hc = inv_mobius(&s1_vec);
            let (commit_qg, pd_qg) =
                pcs.commit(&[&q0_hc, &q1_hc, &g0_hc, &g1_hc, &s0_hc, &s1_hc])?;
            tp.observe_commitment(&commit_qg);
            // Degree witness c on the transcript before ζ (STATEMENT.md "Transcript"): binds
            // the verifier's g_degree_identity check to the shared challenger state.
            tp.observe_k(c_g);

            let zeta: K = tp.sample_k();
            let point = Point::Mobius(zeta);
            let (opened, pcs_opening) = pcs.open(&[&pd_w, &pd_h, &pd_qg], &point, tp.inner())?;

            let mut iter = opened.into_iter();
            let r1_vals = iter.next().unwrap_or_default();
            let r2_vals = iter.next().unwrap_or_default();
            let qg_vals = iter.next().unwrap_or_default();
            if r1_vals.len() != 3 || r2_vals.len() != 2 || qg_vals.len() != 6 {
                return Err(ProveError::Ulin("unexpected opened-value shape"));
            }
            let p_w_z = r1_vals.first().copied().unwrap_or(K::ZERO);
            let p_r0_z = r1_vals.get(1).copied().unwrap_or(K::ZERO);
            let p_r1_z = r1_vals.get(2).copied().unwrap_or(K::ZERO);
            let p_h0_z = r2_vals.first().copied().unwrap_or(K::ZERO);
            let p_h1_z = r2_vals.get(1).copied().unwrap_or(K::ZERO);
            let qv0 = qg_vals.first().copied().unwrap_or(K::ZERO);
            let qv1 = qg_vals.get(1).copied().unwrap_or(K::ZERO);
            let qv2 = qg_vals.get(2).copied().unwrap_or(K::ZERO);
            let qv3 = qg_vals.get(3).copied().unwrap_or(K::ZERO);
            let qv4 = qg_vals.get(4).copied().unwrap_or(K::ZERO);
            let qv5 = qg_vals.get(5).copied().unwrap_or(K::ZERO);
            let binding = Binding::Univariate {
                commit_qg,
                opened_qg: [qv0, qv1, qv2, qv3, qv4, qv5].map(WireK::from_k),
                g_top: WireK::from_k(c_g),
            };
            (
                [p_w_z, p_r0_z, p_r1_z],
                [p_h0_z, p_h1_z],
                binding,
                pcs_opening,
            )
        };

        // Wire-encode all five zero-checks and their mask sums (F, (P), S, L, T).
        let mut zero_checks: Vec<WireZeroCheck> = Vec::new();
        let mut mask_sums: Vec<WireK> = Vec::new();
        zero_checks.push(to_wire(&zc_f_rec));
        mask_sums.push(WireK::from_k(zc_f_rec.mask_sum));
        if let Some(rec) = zc_p_rec.as_ref() {
            zero_checks.push(to_wire(rec));
            mask_sums.push(WireK::from_k(rec.mask_sum));
        }
        zero_checks.push(to_wire(&zc_s_rec));
        mask_sums.push(WireK::from_k(zc_s_rec.mask_sum));
        zero_checks.push(to_wire(&zc_l_rec));
        mask_sums.push(WireK::from_k(zc_l_rec.mask_sum));
        zero_checks.push(to_wire(&zc_t_rec));
        mask_sums.push(WireK::from_k(zc_t_rec.mask_sum));

        let proof: Proof<P> = Proof {
            commit_w,
            commit_h,
            opened_round1: opened_round1.map(WireK::from_k),
            opened_round2: opened_round2.map(WireK::from_k),
            binding,
            pcs_opening,
            zero_checks,
            mask_sums,
            delta_r: WireK::from_k(delta_r),
            roots: vec![],
        };
        // The base-field secret columns are cleared before they drop (STATEMENT.md "Zero
        // knowledge"); the K-valued sumcheck tables derived from them are not.
        for v in [
            &mut w_vec,
            &mut r0_vec,
            &mut r1_vec,
            &mut h0_vec,
            &mut h1_vec,
        ] {
            wipe_f(v);
        }
        Ok(encode_proof(self.profile, &proof)?)
    }
}

/// Overwrites a base-field buffer with zeros; `black_box` keeps the stores from being
/// optimised away (Goldilocks does not implement `Zeroize`).
fn wipe_f(v: &mut [F]) {
    for x in v.iter_mut() {
        *x = F::ZERO;
    }
    core::hint::black_box(&*v);
}

/// Wire form of a ZC record (STATEMENT.md "Proof format"): round polynomials flattened
/// round-major, column-eval claims and the Libra mask evaluation at σ.
fn to_wire(rec: &ZcCompleteRecord) -> WireZeroCheck {
    let mut rounds_flat = Vec::with_capacity(
        rec.sumcheck
            .sumcheck
            .rounds
            .iter()
            .map(|r| r.evals.len())
            .sum(),
    );
    for round in &rec.sumcheck.sumcheck.rounds {
        for e in &round.evals {
            rounds_flat.push(WireK::from_k(*e));
        }
    }
    WireZeroCheck {
        rounds_flat,
        final_evals: rec.final_evals.iter().map(|k| WireK::from_k(*k)).collect(),
        sumcheck_final_value: WireK::from_k(rec.sumcheck_final_value),
        g_at_sigma: WireK::from_k(rec.g_at_sigma),
    }
}

/// Prover-side bundle that carries the sumcheck message plus the derived claim values.
pub struct ZcCompleteRecord {
    pub sigma: Vec<K>,
    pub final_evals: Vec<K>,
    pub mask_sum: K,
    pub columns: Vec<Block>,
    pub mask_base_k: usize,
    pub mask_s: usize,
    pub sumcheck: zerocheck::ZeroCheckProof,
    pub sumcheck_final_value: K,
    pub g_at_sigma: K,
}

impl ZcCompleteRecord {
    pub fn as_record(&self) -> ZcRecord {
        ZcRecord {
            sigma: self.sigma.clone(),
            final_evals: self.final_evals.clone(),
            mask_sum: self.mask_sum,
            g_at_sigma: self.g_at_sigma,
            columns: self.columns.clone(),
            mask_base_k: self.mask_base_k,
            mask_s: self.mask_s,
        }
    }
}

fn run_zc_f(
    layout: &Layout,
    mode: &wardens_ballot::mode::BallotMode,
    masks: &BallotMasks,
    w_vec: &[F],
    tp: &mut Transcript,
) -> Result<ZcCompleteRecord, ProveError> {
    let shape = ZcFShape::new(mode);
    let fb = layout.v.len.trailing_zeros() as usize;
    let cols_blocks = zc_f_column_blocks(layout, mode);
    let cols_k: Vec<Vec<K>> = cols_blocks.iter().map(|b| block_mle_k(w_vec, *b)).collect();
    let act_f_f = zc_f_act(layout);
    let act_k: Vec<K> = act_f_f.into_iter().map(K::from).collect();
    tp.label(b"ZC-F");
    let tau: Vec<K> = tp.sample_k_vec(fb);
    let gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let (mask_sum, mask_s) = (masks.zc_f.sum(), masks.zc_f.s);
    let m = shape.num_constraints();
    let active = crate::groups::on("ZC-F");
    let closure = if active {
        zc_f_closure_or_off(mode, true)
    } else {
        zc_f_closure_or_off(mode, false)
    };
    let (zp, sigma) = zerocheck::prove(
        cols_k,
        &act_k,
        &tau,
        gamma,
        closure,
        m,
        BALLOT_ZC_DEGREE,
        lambda,
        masks.zc_f.clone(),
        tp,
        b"ZC-F-sc",
    );

    for e in &zp.final_evals {
        tp.observe_k(*e);
    }
    let g_at_sigma = masks.zc_f.evaluate(&sigma);
    let (f_base_k, _, _) = mask_k_offsets(layout, mode);
    Ok(ZcCompleteRecord {
        sigma,
        final_evals: zp.final_evals.clone(),
        mask_sum,
        columns: cols_blocks,
        mask_base_k: f_base_k,
        mask_s,
        sumcheck_final_value: zp.sumcheck.final_value,
        g_at_sigma,
        sumcheck: zp,
    })
}

fn run_zc_p(
    layout: &Layout,
    mode: &wardens_ballot::mode::BallotMode,
    masks: &BallotMasks,
    w_vec: &[F],
    tp: &mut Transcript,
) -> Result<Option<ZcCompleteRecord>, ProveError> {
    let Some(mask) = masks.zc_p.clone() else {
        return Ok(None);
    };
    let Some(cols_blocks) = zc_p_column_blocks(layout) else {
        return Ok(None);
    };
    let cols_k: Vec<Vec<K>> = cols_blocks.iter().map(|b| block_mle_k(w_vec, *b)).collect();
    let Some(act_f) = zc_p_act(layout) else {
        return Ok(None);
    };
    let pb = cols_blocks
        .first()
        .map(|b| b.len.trailing_zeros() as usize)
        .unwrap_or(0);
    let act_k: Vec<K> = act_f.into_iter().map(K::from).collect();
    tp.label(b"ZC-P");
    let tau: Vec<K> = tp.sample_k_vec(pb);
    let gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let (mask_sum, mask_s) = (mask.sum(), mask.s);
    let active = crate::groups::on("ZC-P");
    let closure = move |c: &[K]| {
        if active {
            zc_p_closure()(c)
        } else {
            vec![K::ZERO]
        }
    };
    let (zp, sigma) = zerocheck::prove(
        cols_k,
        &act_k,
        &tau,
        gamma,
        closure,
        1,
        BALLOT_ZC_DEGREE,
        lambda,
        mask.clone(),
        tp,
        b"ZC-P-sc",
    );

    for e in &zp.final_evals {
        tp.observe_k(*e);
    }
    let g_at_sigma = mask.evaluate(&sigma);
    let (_, p_base_k, _) = mask_k_offsets(layout, mode);
    Ok(Some(ZcCompleteRecord {
        sigma,
        final_evals: zp.final_evals.clone(),
        mask_sum,
        columns: cols_blocks,
        mask_base_k: p_base_k,
        mask_s,
        sumcheck_final_value: zp.sumcheck.final_value,
        g_at_sigma,
        sumcheck: zp,
    }))
}

/// Build the two base columns of `h = h_0 + u·h_1` (STATEMENT.md "Checks"). `h` is live on
/// the R prefix (`1/(α − w_x)`) and on HT (`mu_v/(α − T_v)` for the 256-entry table at MU's
/// address). Every other cell gets a fresh K sample so the committed polynomial reveals
/// nothing about live rows. A zero denominator aborts with `ProveError::Ulin`.
fn build_h_columns(
    layout: &Layout,
    w_vec: &[F],
    alpha: K,
    rng: &mut StdRng,
) -> Result<(Vec<F>, Vec<F>), ProveError> {
    use rand::RngExt;
    let big_n = layout.n;
    let mut h = vec![K::ZERO; big_n];
    // R prefix: h_x = 1/(α − w_x).
    let r_off = layout.r.offset;
    let r_live = layout.r.live;
    let r_slice = w_vec.get(r_off..r_off + r_live).unwrap_or(&[]);
    let inv_r = invert_denominators(alpha, r_slice).map_err(|_| ProveError::Ulin("zero α−w"))?;
    for (i, v) in inv_r.into_iter().enumerate() {
        if let Some(cell) = h.get_mut(r_off + i) {
            *cell = v;
        }
    }
    // HT: ht_v = mu_v / (α − T_v) on the first 256 slots of MU's address.
    let t_table = lookup_table();
    let mut denoms_t = Vec::with_capacity(TABLE_LEN);
    for v in 0..TABLE_LEN {
        let tv = t_table.get(v).copied().unwrap_or(K::ZERO);
        let d = alpha - tv;
        if d == K::ZERO {
            return Err(ProveError::Ulin("zero α−T"));
        }
        denoms_t.push(d);
    }
    // Batch-invert the 256 denominators.
    let mut prefix = Vec::with_capacity(TABLE_LEN);
    let mut acc = K::ONE;
    for d in &denoms_t {
        prefix.push(acc);
        acc *= *d;
    }
    let mut inv_acc = acc.try_inverse().ok_or(ProveError::Ulin("zero α−T"))?;
    let mut inv_t = vec![K::ZERO; TABLE_LEN];
    for i in (0..TABLE_LEN).rev() {
        let d = denoms_t.get(i).copied().unwrap_or(K::ONE);
        let p = prefix.get(i).copied().unwrap_or(K::ONE);
        if let Some(cell) = inv_t.get_mut(i) {
            *cell = inv_acc * p;
        }
        inv_acc *= d;
    }
    let ht_off = layout.mu.offset;
    for v in 0..TABLE_LEN {
        let mu_v = w_vec.get(ht_off + v).copied().unwrap_or(F::ZERO);
        let ht_v = K::from(mu_v) * inv_t.get(v).copied().unwrap_or(K::ZERO);
        if let Some(cell) = h.get_mut(ht_off + v) {
            *cell = ht_v;
        }
    }
    // Every other cell: fresh K sample so each reveal of `h̃` hits a random slot.
    let r_end = r_off + layout.r.len;
    let ht_end = ht_off + layout.mu.len;
    for (addr, cell) in h.iter_mut().enumerate() {
        let in_r_live = addr >= r_off && addr < r_off + r_live;
        let in_ht_live = addr >= ht_off && addr < ht_off + TABLE_LEN;
        if !in_r_live && !in_ht_live {
            // R pad, HT pad, every outside-block cell: random K.
            *cell = {
                let a = rng.random::<F>();
                let b = rng.random::<F>();
                crate::field::base_to_k(a, b)
            };
        }
        let _ = (r_end, ht_end);
    }
    // Split into two base halves, then clear the K vector (the LogUp inverses are secret;
    // STATEMENT.md "Zero knowledge").
    let mut h0 = Vec::with_capacity(big_n);
    let mut h1 = Vec::with_capacity(big_n);
    for v in &h {
        let (a, b) = crate::field::k_to_base(*v);
        h0.push(a);
        h1.push(b);
    }
    for x in h.iter_mut() {
        *x = K::ZERO;
    }
    core::hint::black_box(&h);
    Ok((h0, h1))
}

/// ZC-L: `act_R · (h · (α − w) − 1) = 0` over the full `log N` hypercube (STATEMENT.md
/// "Checks" §ZC-L).
#[allow(clippy::too_many_arguments)]
fn run_zc_l(
    layout: &Layout,
    mode: &wardens_ballot::mode::BallotMode,
    masks: &BallotMasks,
    w_vec: &[F],
    h0: &[F],
    h1: &[F],
    alpha: K,
    tp: &mut Transcript,
) -> Result<ZcCompleteRecord, ProveError> {
    let log_n = layout.n.trailing_zeros() as usize;
    let big_n = layout.n;
    // h column as a K table (combined on the fly).
    let h_col: Vec<K> = (0..big_n)
        .map(|i| {
            let a = h0.get(i).copied().unwrap_or(F::ZERO);
            let b = h1.get(i).copied().unwrap_or(F::ZERO);
            K::from(a) + k_unit() * K::from(b)
        })
        .collect();
    let w_col: Vec<K> = (0..big_n)
        .map(|i| K::from(w_vec.get(i).copied().unwrap_or(F::ZERO)))
        .collect();
    let act_f = crate::mle::prefix_indicator(layout.r.live, log_n);
    let act_k: Vec<K> = act_f.into_iter().map(K::from).collect();
    tp.label(b"ZC-L");
    let tau: Vec<K> = tp.sample_k_vec(log_n);
    let gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let (mask_sum, mask_s) = (masks.zc_l.sum(), masks.zc_l.s);
    let active = crate::groups::on("ZC-L");
    let closure = move |c: &[K]| -> Vec<K> {
        if !active {
            return vec![K::ZERO];
        }
        let h = c.first().copied().unwrap_or(K::ZERO);
        let w = c.get(1).copied().unwrap_or(K::ZERO);
        vec![h * (alpha - w) - K::ONE]
    };
    let (zp, sigma) = zerocheck::prove(
        vec![h_col, w_col],
        &act_k,
        &tau,
        gamma,
        closure,
        1,
        BALLOT_ZC_DEGREE,
        lambda,
        masks.zc_l.clone(),
        tp,
        b"ZC-L-sc",
    );
    for e in &zp.final_evals {
        tp.observe_k(*e);
    }
    let g_at_sigma = masks.zc_l.evaluate(&sigma);
    Ok(ZcCompleteRecord {
        sigma,
        final_evals: zp.final_evals.clone(),
        mask_sum,
        columns: vec![
            crate::claims::full_n_block(layout),
            crate::claims::full_n_block(layout),
        ],
        mask_base_k: crate::claims::widths_for(layout, mode).l_off,
        mask_s,
        sumcheck_final_value: zp.sumcheck.final_value,
        g_at_sigma,
        sumcheck: zp,
    })
}

/// ZC-T: `act_T · (ht · (α − T) − mu) = 0` over the 9-variable HT block (STATEMENT.md
/// "Checks" §ZC-T). `T` is public; final_eval[2] is T̃(σ_T) (verifier recomputes it).
#[allow(clippy::too_many_arguments)]
fn run_zc_t(
    layout: &Layout,
    mode: &wardens_ballot::mode::BallotMode,
    masks: &BallotMasks,
    w_vec: &[F],
    h0: &[F],
    h1: &[F],
    alpha: K,
    tp: &mut Transcript,
) -> Result<ZcCompleteRecord, ProveError> {
    let ht_off = layout.mu.offset;
    let block_len = layout.mu.len;
    let ht_col: Vec<K> = (0..block_len)
        .map(|i| {
            let a = h0.get(ht_off + i).copied().unwrap_or(F::ZERO);
            let b = h1.get(ht_off + i).copied().unwrap_or(F::ZERO);
            K::from(a) + k_unit() * K::from(b)
        })
        .collect();
    let mu_col: Vec<K> = (0..block_len)
        .map(|i| K::from(w_vec.get(ht_off + i).copied().unwrap_or(F::ZERO)))
        .collect();
    // Public table column: first 256 entries from `lookup::table`, pad to 512 with the extra
    // zero slot 255 repeated (STATEMENT.md "Checks" §Lookup).
    let t_table = lookup_table();
    let mut t_col: Vec<K> = Vec::with_capacity(block_len);
    for i in 0..block_len {
        t_col.push(t_table.get(i % TABLE_LEN).copied().unwrap_or(K::ZERO));
    }
    let mut act_f = vec![F::ZERO; block_len];
    for cell in act_f.iter_mut().take(TABLE_LEN) {
        *cell = F::ONE;
    }
    let act_k: Vec<K> = act_f.into_iter().map(K::from).collect();
    tp.label(b"ZC-T");
    let s = ZC_T_S;
    let tau: Vec<K> = tp.sample_k_vec(s);
    let gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let (mask_sum, mask_s) = (masks.zc_t.sum(), masks.zc_t.s);
    let active = crate::groups::on("ZC-T");
    let closure = move |c: &[K]| -> Vec<K> {
        if !active {
            return vec![K::ZERO];
        }
        let ht = c.first().copied().unwrap_or(K::ZERO);
        let mu = c.get(1).copied().unwrap_or(K::ZERO);
        let t = c.get(2).copied().unwrap_or(K::ZERO);
        vec![ht * (alpha - t) - mu]
    };
    let (zp, sigma) = zerocheck::prove(
        vec![ht_col, mu_col, t_col],
        &act_k,
        &tau,
        gamma,
        closure,
        1,
        BALLOT_ZC_DEGREE,
        lambda,
        masks.zc_t.clone(),
        tp,
        b"ZC-T-sc",
    );
    for e in &zp.final_evals {
        tp.observe_k(*e);
    }
    let g_at_sigma = masks.zc_t.evaluate(&sigma);
    Ok(ZcCompleteRecord {
        sigma,
        final_evals: zp.final_evals.clone(),
        mask_sum,
        columns: vec![layout.ht, layout.mu],
        mask_base_k: crate::claims::widths_for(layout, mode).t_off,
        mask_s,
        sumcheck_final_value: zp.sumcheck.final_value,
        g_at_sigma,
        sumcheck: zp,
    })
}

fn run_zc_s(
    layout: &Layout,
    mode: &wardens_ballot::mode::BallotMode,
    masks: &BallotMasks,
    w_vec: &[F],
    tp: &mut Transcript,
) -> Result<ZcCompleteRecord, ProveError> {
    let cols_blocks = zc_s_column_blocks(layout);
    let cols_k: Vec<Vec<K>> = cols_blocks.iter().map(|b| block_mle_k(w_vec, *b)).collect();
    let act_f = zc_s_act(layout);
    let sb = layout.s.len.trailing_zeros() as usize;
    let act_k: Vec<K> = act_f.into_iter().map(K::from).collect();
    tp.label(b"ZC-S");
    let tau: Vec<K> = tp.sample_k_vec(sb);
    let gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let (mask_sum, mask_s) = (masks.zc_s.sum(), masks.zc_s.s);
    let active = crate::groups::on("ZC-S");
    let closure = move |c: &[K]| {
        if active {
            zc_s_closure()(c)
        } else {
            vec![K::ZERO]
        }
    };
    let (zp, sigma) = zerocheck::prove(
        cols_k,
        &act_k,
        &tau,
        gamma,
        closure,
        1,
        BALLOT_ZC_DEGREE,
        lambda,
        masks.zc_s.clone(),
        tp,
        b"ZC-S-sc",
    );

    for e in &zp.final_evals {
        tp.observe_k(*e);
    }
    let g_at_sigma = masks.zc_s.evaluate(&sigma);
    let (_, _, s_base_k) = mask_k_offsets(layout, mode);
    Ok(ZcCompleteRecord {
        sigma,
        final_evals: zp.final_evals.clone(),
        mask_sum,
        columns: cols_blocks,
        mask_base_k: s_base_k,
        mask_s,
        sumcheck_final_value: zp.sumcheck.final_value,
        g_at_sigma,
        sumcheck: zp,
    })
}

fn zc_f_closure_or_off(
    mode: &wardens_ballot::mode::BallotMode,
    active: bool,
) -> impl Fn(&[K]) -> Vec<K> + Clone {
    let m = ZcFShape::new(mode).num_constraints();
    let active_closure = zc_f_closure(mode);
    move |cols: &[K]| {
        if active {
            active_closure(cols)
        } else {
            vec![K::ZERO; m]
        }
    }
}

/// Fill the R block (`r_{i,j}[t]` at `(i·RANK + j)·D + t`, signed lift to F).
fn fill_r(layout: &Layout, w: &PackageWitness, w_vec: &mut [F]) {
    let r_off = layout.r.offset;
    for (i, ri) in w.r.iter().enumerate() {
        for (j, poly) in ri.as_chunks::<D>().0.iter().enumerate() {
            for (t_idx, &c) in poly.iter().enumerate() {
                let addr = r_off + (i * RANK + j) * D + t_idx;
                if let Some(cell) = w_vec.get_mut(addr) {
                    *cell = i8_to_f(c);
                }
            }
        }
    }
}

/// Fill the A block (`a_{l,k}` from `w.coeffs[l][k]` for `1 ≤ k < θ`).
fn fill_a(layout: &Layout, w: &PackageWitness, w_vec: &mut [F]) {
    for l in 0..layout.lanes {
        for k in 1..layout.theta {
            let addr = layout.a.offset + l * (layout.theta - 1) + (k - 1);
            let fp = w.coeffs.get(l).and_then(|c| c.get(k)).copied();
            if let (Some(c), Some(cell)) = (fp, w_vec.get_mut(addr)) {
                *cell = fp_to_f(c);
            }
        }
    }
}

/// MU multiplicities from the live R coefficients (STATEMENT.md "Checks"). For every R entry
/// in `[−127, 127]`, increments `mu[c + 127]`. Values outside the range (a tampered witness)
/// are left uncounted on purpose: the resulting lookup sum is nonzero and the verifier
/// refuses the proof. R pads do not contribute.
fn fill_mu_from_r(layout: &Layout, w_vec: &mut [F]) -> Result<(), ProveError> {
    use crate::lookup::{TABLE_LEN, mu_index};
    use p3_field::PrimeField64;
    let mut mults = vec![0u64; TABLE_LEN];
    let r_off = layout.r.offset;
    let r_live = layout.r.live;
    for addr in r_off..r_off + r_live {
        let fp = w_vec.get(addr).copied().unwrap_or(F::ZERO);
        let c = signed_from_f(fp.as_canonical_u64());
        if let Some(idx) = mu_index(c)
            && let Some(cell) = mults.get_mut(idx)
        {
            *cell = cell.saturating_add(1);
        }
    }
    for (v, &n) in mults.iter().enumerate() {
        if let Some(cell) = w_vec.get_mut(layout.mu.offset + v) {
            *cell = F::from_u64(n);
        }
    }
    Ok(())
}

/// Map a canonical Goldilocks `u64` back to a signed byte in `[−127, 127]`. Values above `p/2`
/// came from a signed-lift, so they decode to the negative representative. A tampered entry
/// outside the range returns a value outside `i8` and `mu_index` rejects it.
fn signed_from_f(u: u64) -> i32 {
    const P: u64 = 0xFFFF_FFFF_0000_0001;
    if u >= P / 2 {
        (u as i128 - P as i128) as i32
    } else {
        u as i32
    }
}

/// Fill `PADW` with uniform base F elements (the ZK pad; STATEMENT.md "Zero knowledge").
fn fill_padw(layout: &Layout, rng: &mut StdRng, w_vec: &mut [F]) {
    use rand::RngExt;
    let padw_off = layout.padw.offset;
    let padw_len = layout.padw.len;
    for addr in padw_off..padw_off + padw_len {
        if let Some(cell) = w_vec.get_mut(addr) {
            *cell = rng.random::<F>();
        }
    }
}

pub(crate) fn block_mle_k(w: &[F], block: Block) -> Vec<K> {
    (0..block.len)
        .map(|i| K::from(w.get(block.offset + i).copied().unwrap_or(F::ZERO)))
        .collect()
}

/// Split a K-coefficient vector into (base, base) pairs.
pub(crate) fn split_k(c: &[K]) -> (Vec<F>, Vec<F>) {
    let mut a = Vec::with_capacity(c.len());
    let mut b = Vec::with_capacity(c.len());
    for &x in c {
        let (xa, xb) = crate::field::k_to_base(x);
        a.push(xa);
        b.push(xb);
    }
    (a, b)
}

/// The `u` generator of the K extension.
pub(crate) fn k_unit() -> K {
    crate::field::base_to_k(F::ZERO, F::ONE)
}

/// Re-exported alias for the verifier.
pub(crate) fn decode<P: Pcs>(profile: Profile, bytes: &[u8]) -> Result<Proof<P>, WireError> {
    decode_proof::<P>(profile, bytes)
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::fixture_with_census;

    use super::*;
    use crate::config::B16;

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

    #[test]
    fn new_builds_matrix_and_layout_at_bench_fixture() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::with_profile(f.policy.clone(), B16).unwrap();
        assert_eq!(p.layout.nu, 5);
        assert_eq!(p.layout.theta, 3);
    }

    #[test]
    fn prove_runs_the_end_to_end_flow_on_bench_nu5() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(1),
        );
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let bytes = p.prove(&pkg, &w, 7).expect("prove");
        assert!(!bytes.is_empty());
    }

    #[test]
    fn roundtrip_bench_nu5() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xB),
        );
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let bytes = p.prove(&pkg, &w, 7).expect("prove");
        p.verify(&pkg, 7, &bytes).expect("verify honest");

        assert!(p.verify(&pkg, 0, &bytes).is_err(), "weight = 0");
        let (_, pkg2, _) = f.ballot(
            1,
            &[2, 2, 1, 1, 0, 0, 3, 3],
            4,
            &mut StdRng::seed_from_u64(0xC),
        );
        assert!(p.verify(&pkg2, 7, &bytes).is_err(), "other package");
    }

    /// Every backend proves and verifies the ν = 5 bench ballot at both profiles, and the
    /// proof of one backend is refused by another (its version byte names the backend).
    #[test]
    fn roundtrip_every_backend_at_nu5() {
        use crate::config::{ALL_PROFILES, Backend};
        use crate::pcs::basefold::BasefoldPcs;
        use crate::pcs::fri::FriPcs;
        use crate::pcs::ligero::LigeroPcs;
        use crate::pcs::whir::WhirPcs;
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xBAC),
        );
        let fri = Prover::<FriPcs>::new(f.policy.clone()).unwrap();
        let fri_bytes = fri.prove(&pkg, &w, 7).expect("fri prove");
        for profile in ALL_PROFILES {
            let bytes = match profile.backend {
                Backend::Fri => {
                    let p = Prover::<FriPcs>::with_profile(f.policy.clone(), profile).unwrap();
                    let b = p.prove(&pkg, &w, 7).expect("prove");
                    p.verify(&pkg, 7, &b).expect("verify");
                    assert!(p.verify(&pkg, 0, &b).is_err(), "weight = 0");
                    b
                }
                Backend::Basefold => {
                    let p = Prover::<BasefoldPcs>::with_profile(f.policy.clone(), profile).unwrap();
                    let b = p.prove(&pkg, &w, 7).expect("prove");
                    p.verify(&pkg, 7, &b).expect("verify");
                    assert!(p.verify(&pkg, 0, &b).is_err(), "weight = 0");
                    assert!(p.verify(&pkg, 7, &fri_bytes).is_err(), "fri proof refused");
                    b
                }
                Backend::Ligero => {
                    let p = Prover::<LigeroPcs>::with_profile(f.policy.clone(), profile).unwrap();
                    let b = p.prove(&pkg, &w, 7).expect("prove");
                    p.verify(&pkg, 7, &b).expect("verify");
                    assert!(p.verify(&pkg, 0, &b).is_err(), "weight = 0");
                    assert!(p.verify(&pkg, 7, &fri_bytes).is_err(), "fri proof refused");
                    b
                }
                Backend::Whir => {
                    let p = Prover::<WhirPcs>::with_profile(f.policy.clone(), profile).unwrap();
                    let b = p.prove(&pkg, &w, 7).expect("prove");
                    p.verify(&pkg, 7, &b).expect("verify");
                    assert!(p.verify(&pkg, 0, &b).is_err(), "weight = 0");
                    assert!(p.verify(&pkg, 7, &fri_bytes).is_err(), "fri proof refused");
                    b
                }
            };
            eprintln!("{}: {} bytes", profile.label(), bytes.len());
            assert!(fri.verify(&pkg, 7, &bytes).is_err() || profile.backend == Backend::Fri);
        }
    }

    /// ν = 16 with a small mode: N = 2^18 and the G block must hold ZC-L's longer mask
    /// (`Layout::new` sizes it from the real `log N`); an honest proof verifies.
    #[test]
    fn roundtrip_nu16_small_mode() {
        use crate::config::B4;
        let mode = BallotMode {
            num_fields: 4,
            min_value: 0,
            max_value: 1,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 1,
            min_value_sum: 1,
            cost_from_weight: false,
            weighted: false,
        };
        let f = fixture_with_census(16, 9, mode, 20, 6, 6, 2);
        let p = SumcheckProver::with_profile(f.policy.clone(), B4).unwrap();
        assert_eq!(p.layout.n, 1 << 18);
        let (_, pkg, w) = f.ballot(0, &[0, 1, 0, 0], 1, &mut StdRng::seed_from_u64(3));
        let bytes = p.prove(&pkg, &w, 1).expect("prove");
        p.verify(&pkg, 1, &bytes)
            .expect("verify honest ν = 16 small mode");
    }

    #[test]
    fn profile_of_another_backend_is_refused() {
        use crate::config::BASEFOLD_B16;
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        assert!(matches!(
            SumcheckProver::with_profile(f.policy.clone(), BASEFOLD_B16),
            Err(ProveError::Pcs(PcsError::Backend { .. }))
        ));
    }

    fn unique_mode() -> BallotMode {
        BallotMode {
            num_fields: 4,
            min_value: 1,
            max_value: 4,
            unique_values: true,
            cost_exponent: 1,
            max_value_sum: 10,
            min_value_sum: 10,
            cost_from_weight: false,
            weighted: false,
        }
    }

    #[test]
    fn roundtrip_unique_mode_accepts_and_refuses_duplicate() {
        // ZC-P over unique mode: honest run roundtrips; a duplicate vote is refused by the
        // verifier through the ZC-P zero-check + U-LIN DIF-copy binding (STATEMENT.md
        // "Checks" §ZC-P and "Linear claims and U-LIN" §DIF copies).
        let f = fixture_with_census(3, 3, unique_mode(), 10, 2, 4, 7);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg_ok, w_ok) = f.ballot(0, &[1, 2, 3, 4], 1, &mut StdRng::seed_from_u64(0xA));
        let b = p.prove(&pkg_ok, &w_ok, 1).expect("prove honest");
        p.verify(&pkg_ok, 1, &b).expect("verify honest");

        let (_, pkg_bad, w_bad) = crate::witness::with_skip_ballot_check(|| {
            f.ballot(0, &[1, 2, 2, 4], 1, &mut StdRng::seed_from_u64(0xA2))
        });
        let b_bad = crate::witness::with_skip_ballot_check(|| p.prove(&pkg_bad, &w_bad, 1));
        assert!(
            matches!(
                b_bad.as_deref().map(|b| p.verify(&pkg_bad, 1, b)),
                Ok(Err(VerifyError::ZeroCheck("ZC-P")))
            ),
            "duplicate vote must fail"
        );
    }

    fn tamper_hook(patch: impl Fn(&mut [F], &Layout) + 'static) -> super::TamperFn {
        Box::new(patch)
    }

    #[test]
    fn neg_zc_f_vlo_bit_tampered_is_refused() {
        // Flip a VLO bit to 2 (not boolean); ZC-F booleanity fails (STATEMENT.md "Checks"
        // §ZC-F `vlo_c(vlo_c − 1)`).
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xF1),
        );
        let bytes = with_tamper(
            tamper_hook(|wv, l| {
                if let Some(b) = l.vlo.first()
                    && let Some(cell) = wv.get_mut(b.offset)
                {
                    *cell = F::from_u64(2);
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with tamper"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::ZeroCheck("ZC-F"))
        ));
    }

    #[test]
    fn neg_zc_s_compensated_bit_tamper_is_refused() {
        // The input of `kill_zc_s_group_off_passes_compensated_tamper` with ZC-S on: clo_0 = 2
        // and clo_1 = (p−1)/2 keep BAL-MIN's linear sum, so only ZC-S's booleanity refuses
        // (STATEMENT.md "Checks" §ZC-S).
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xA3),
        );
        let bytes = with_tamper(
            tamper_hook(|wv, l| {
                let s0 = l.s.offset;
                if let Some(cell) = wv.get_mut(s0 + 1) {
                    *cell = F::from_u64(2);
                }
                if let Some(cell) = wv.get_mut(s0 + 2) {
                    *cell = F::from_u64(0x7FFF_FFFF_8000_0000);
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with compensated tamper"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::ZeroCheck("ZC-S"))
        ));
    }

    #[test]
    fn neg_bal_cost_cell_tampered_is_refused() {
        // Tamper S[0] (the cost cell); U-LIN BAL-COST breaks (STATEMENT.md "Checks"
        // §U-LIN/BAL-COST). ZC-S accepts because S[0] is not a bit row, so the refusal is
        // the batched identity.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xF2),
        );
        let bytes = with_tamper(
            tamper_hook(|wv, l| {
                if let Some(cell) = wv.get_mut(l.s.offset) {
                    *cell = F::from_u64(42);
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with tamper"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::IdentityFailed)
        ));
    }

    #[test]
    fn neg_zc_f_p2_tampered_is_refused() {
        // Tamper P2[0]; ZC-F `p2 − v²` row breaks (STATEMENT.md "Checks" §ZC-F).
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xF3),
        );
        let bytes = with_tamper(
            tamper_hook(|wv, l| {
                if let Some(b) = l.p2
                    && let Some(cell) = wv.get_mut(b.offset)
                {
                    *cell = F::from_u64(123);
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with tamper"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::ZeroCheck("ZC-F"))
        ));
    }

    #[test]
    fn neg_bal_vote_above_max_is_refused() {
        // Vote above the mode's max; ZC-F upper-sum row breaks (STATEMENT.md "Checks"
        // §ZC-F). Needs a mode where bitlen(max) allows a packable bad vote.
        let m = BallotMode {
            num_fields: 8,
            min_value: 0,
            max_value: 5,
            unique_values: false,
            cost_exponent: 1,
            max_value_sum: 40,
            min_value_sum: 0,
            cost_from_weight: false,
            weighted: false,
        };
        let f = fixture_with_census(5, 3, m, 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = crate::witness::with_skip_ballot_check(|| {
            f.ballot(
                0,
                &[6, 1, 0, 2, 3, 3, 0, 1],
                1,
                &mut StdRng::seed_from_u64(0xF4),
            )
        });
        let bytes = crate::witness::with_skip_ballot_check(|| {
            p.prove(&pkg, &w, 1).expect("prove above max")
        });
        assert!(matches!(
            p.verify(&pkg, 1, &bytes),
            Err(VerifyError::ZeroCheck("ZC-F"))
        ));
    }

    #[test]
    fn kill_zc_f_group_off_passes_tampered_witness() {
        // Kill test: VLO bits are read only by ZC-F (not by any BAL-* functional). With the
        // group off on both sides the sumcheck constraint returns zero everywhere, so the
        // tampered VLO entry passes verification. Pair of `neg_zc_f_vlo_bit_tampered_is_refused`.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xA1),
        );
        crate::groups::with_disabled(&["ZC-F"], || {
            let bytes = with_tamper(
                tamper_hook(|wv, l| {
                    if let Some(b) = l.vlo.first()
                        && let Some(cell) = wv.get_mut(b.offset)
                    {
                        *cell = F::from_u64(2);
                    }
                }),
                || p.prove(&pkg, &w, 7).expect("prove with ZC-F off"),
            );
            p.verify(&pkg, 7, &bytes)
                .expect("verify accepts with ZC-F off");
        });
    }

    #[test]
    fn kill_zc_s_group_off_passes_compensated_tamper() {
        // Kill test for ZC-S: tamper clo_0 to 2 and clo_1 to (p−1)/2 so BAL-MIN's linear
        // sum `cost − Σ 2^c clo_c` is preserved (33 = 2 + 2·(p−1)/2 + 32 mod p). ZC-S's
        // booleanity `s·(s−1)` catches both; with the group off, verification accepts.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xA2),
        );
        crate::groups::with_disabled(&["ZC-S"], || {
            let bytes = with_tamper(
                tamper_hook(|wv, l| {
                    let s0 = l.s.offset;
                    if let Some(cell) = wv.get_mut(s0 + 1) {
                        *cell = F::from_u64(2);
                    }
                    if let Some(cell) = wv.get_mut(s0 + 2) {
                        // (p − 1)/2 in Goldilocks.
                        *cell = F::from_u64(0x7FFF_FFFF_8000_0000);
                    }
                }),
                || p.prove(&pkg, &w, 7).expect("prove with ZC-S off"),
            );
            p.verify(&pkg, 7, &bytes)
                .expect("verify accepts with ZC-S off");
        });
    }

    #[test]
    fn kill_zc_p_group_off_passes_tampered_unique() {
        // Kill test for ZC-P: tamper an INV cell. The DIF-copy U-LIN claims only read
        // `dif − v_a + v_b`; INV is only read by ZC-P `dif·inv − 1`. Group off → accepts.
        let f = fixture_with_census(3, 3, unique_mode(), 10, 2, 4, 7);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        crate::groups::with_disabled(&["ZC-P"], || {
            let (_, pkg, w) = f.ballot(0, &[1, 2, 3, 4], 1, &mut StdRng::seed_from_u64(0xA3));
            let bytes = with_tamper(
                tamper_hook(|wv, l| {
                    if let Some(b) = l.inv
                        && let Some(cell) = wv.get_mut(b.offset)
                    {
                        *cell = F::from_u64(42);
                    }
                }),
                || p.prove(&pkg, &w, 1).expect("prove with ZC-P off"),
            );
            p.verify(&pkg, 1, &bytes)
                .expect("verify accepts with ZC-P off");
        });
    }

    #[test]
    fn neg_bal_coefficient_above_bound_is_refused() {
        // R[0] tampered to 128 (outside [−127, 127]): the lookup identity Σ_R h = Σ_T mu·ht
        // breaks because MU has no slot for 128 (STATEMENT.md "Checks"). The U-LIN identity
        // at ζ then disagrees.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xB0),
        );
        let bytes = with_tamper(
            tamper_hook(|wv, l| {
                if let Some(cell) = wv.get_mut(l.r.offset) {
                    *cell = F::from_u64(128);
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with tampered R[0]"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::IdentityFailed)
        ));
    }

    #[test]
    fn neg_zc_t_sum_preserving_ht_tamper_is_refused() {
        // The input of `kill_zc_t_group_off_passes_sum_preserving_ht_tamper` with ZC-T on:
        // ht[0] += 1 and ht[1] −= 1 keep the lookup sum, so only ZC-T's
        // `ht·(α − T) − mu` rows refuse (STATEMENT.md "Checks" §ZC-T).
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xB3),
        );
        let bytes = with_h_tamper(
            tamper_hook(|hv, l| {
                if let Some(cell) = hv.get_mut(l.mu.offset) {
                    *cell += F::ONE;
                }
                if let Some(cell) = hv.get_mut(l.mu.offset + 1) {
                    *cell -= F::ONE;
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with ht tamper"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::ZeroCheck("ZC-T"))
        ));
    }

    #[test]
    fn neg_lookup_sum_mu_tampered_is_refused() {
        // MU[idx] incremented before h is built, so ZC-T still holds (ht follows mu) and the
        // U-LIN lookup sum Σ_R h − Σ_HT ht ≠ 0 refuses (STATEMENT.md "Checks" §U-LIN).
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xB1),
        );
        let bytes = with_tamper(
            tamper_hook(|wv, l| {
                if let Some(cell) = wv.get_mut(l.mu.offset) {
                    *cell += F::ONE;
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with tampered MU"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::IdentityFailed)
        ));
    }

    #[test]
    fn neg_zc_l_h_tampered_is_refused() {
        // The input of `kill_zc_l_group_off_passes_sum_preserving_h_tamper` with ZC-L on:
        // h[0] += 1 and h[1] −= 1 on the R prefix keep the lookup sum, so only ZC-L's
        // `h·(α − w) − 1` rows refuse (STATEMENT.md "Checks" §ZC-L).
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xB2),
        );
        let bytes = with_h_tamper(
            tamper_hook(|hv, l| {
                if let Some(cell) = hv.get_mut(l.r.offset) {
                    *cell += F::ONE;
                }
                if let Some(cell) = hv.get_mut(l.r.offset + 1) {
                    *cell -= F::ONE;
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with h tamper"),
        );
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::ZeroCheck("ZC-L"))
        ));
    }

    #[test]
    fn kill_zc_l_group_off_passes_sum_preserving_h_tamper() {
        // Kill test for ZC-L: tamper h[0] += δ and h[1] −= δ on the R prefix so Σ_R h stays
        // honest. ZC-L fails locally; the lookup sum does not. Group off → both sides
        // return K::ZERO for the constraint and verify accepts.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xC0),
        );
        crate::groups::with_disabled(&["ZC-L"], || {
            let bytes = with_h_tamper(
                tamper_hook(|hv, l| {
                    if let Some(cell) = hv.get_mut(l.r.offset) {
                        *cell += F::ONE;
                    }
                    if let Some(cell) = hv.get_mut(l.r.offset + 1) {
                        *cell -= F::ONE;
                    }
                }),
                || p.prove(&pkg, &w, 7).expect("prove with ZC-L off"),
            );
            p.verify(&pkg, 7, &bytes)
                .expect("verify accepts with ZC-L off");
        });
    }

    #[test]
    fn kill_zc_t_group_off_passes_sum_preserving_ht_tamper() {
        // Kill test for ZC-T: tamper ht[0] += δ and ht[1] −= δ in the HT block so Σ_HT ht
        // stays honest. ZC-T's local constraint fails at rows 0/1; the lookup sum does not.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xC1),
        );
        crate::groups::with_disabled(&["ZC-T"], || {
            let bytes = with_h_tamper(
                tamper_hook(|hv, l| {
                    if let Some(cell) = hv.get_mut(l.mu.offset) {
                        *cell += F::ONE;
                    }
                    if let Some(cell) = hv.get_mut(l.mu.offset + 1) {
                        *cell -= F::ONE;
                    }
                }),
                || p.prove(&pkg, &w, 7).expect("prove with ZC-T off"),
            );
            p.verify(&pkg, 7, &bytes)
                .expect("verify accepts with ZC-T off");
        });
    }

    #[test]
    fn neg_ulin_g_degree_shift_is_refused() {
        // Simulates the F1 degree attack: shift the on-transcript c away from g_{N−2} so
        // the honest s = (Y²·g) mod Z_H no longer matches ζ²·g(ζ) − c·Z_H(ζ), which the
        // U-LIN-DEG gate catches (STATEMENT.md "Checks" §U-LIN). U-LIN itself passes
        // (its identity does not read c), so the refusal comes from the degree gate.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xD16),
        );
        let bytes = super::with_qg_shift(K::from_u64(42), || {
            p.prove(&pkg, &w, 7).expect("prove with c shifted")
        });
        assert!(matches!(
            p.verify(&pkg, 7, &bytes),
            Err(VerifyError::IdentityFailed)
        ));
    }

    #[test]
    fn kill_ulin_g_degree_shift_passes_with_check_off() {
        // Kill pair of `neg_ulin_g_degree_shift_is_refused`: with U-LIN-DEG off the s-check
        // is skipped, so the same shifted-c proof verifies. Pins that the refusal above
        // comes from the degree gate alone (STATEMENT.md "Checks" §U-LIN).
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xD17),
        );
        crate::groups::with_disabled(&["U-LIN-DEG"], || {
            let bytes = super::with_qg_shift(K::from_u64(42), || {
                p.prove(&pkg, &w, 7).expect("prove with c shifted")
            });
            p.verify(&pkg, 7, &bytes)
                .expect("verify accepts with U-LIN-DEG off");
        });
    }

    #[test]
    fn roundtrip_bench_nu16_theta9() {
        // ν = 16, θ = 9: wide policy exercises the full witness size and the Prefix claim
        // on the R block (STATEMENT.md "Checks").
        use std::time::Instant;
        let f = fixture_with_census(16, 9, bench_mode(), 10, 6, 6, 0xA16);
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0xB16),
        );
        let t = Instant::now();
        let bytes = p.prove(&pkg, &w, 7).expect("prove ν=16");
        let prove_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        p.verify(&pkg, 7, &bytes).expect("verify ν=16");
        let verify_ms = t.elapsed().as_secs_f64() * 1e3;
        eprintln!(
            "roundtrip nu=16 prove_ms={prove_ms:.1} verify_ms={verify_ms:.1} bytes={}",
            bytes.len()
        );
    }

    #[test]
    fn two_proofs_of_the_same_witness_differ_in_mask_sums() {
        // Each run draws fresh Libra masks and R mask (hedged RNG), so the mask sums and
        // claimed openings must differ between two proofs of the same witness
        // (STATEMENT.md "Zero knowledge").
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0x2BAD),
        );
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        let b1 = p.prove(&pkg, &w, 7).unwrap();
        let b2 = p.prove(&pkg, &w, 7).unwrap();
        let d1 = decode::<FriPcs>(B16, &b1).unwrap();
        let d2 = decode::<FriPcs>(B16, &b2).unwrap();
        assert_ne!(d1.mask_sums, d2.mask_sums, "mask sums must be fresh");
        assert_ne!(d1.opened_round1, d2.opened_round1, "openings must be fresh");
    }
}
