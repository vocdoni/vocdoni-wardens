//! `Prover<P>::verify` (STATEMENT.md "API"). Rebuilds the transcript in the exact order
//! the prover followed (STATEMENT.md "Transcript"), verifies the five zero-checks, then
//! binds the linear claims either through the Aurora identity at `ζ` (FRI) or through the
//! collapse sumcheck at `r` (STATEMENT.md "Checks" §U-LIN, §U-LIN-ML) and the backend's
//! opening. The verifier never builds a size-`N` table: ZC-G's activity indicator is the
//! closed-form prefix MLE.

use p3_field::{Field, PrimeCharacteristicRing, PrimeField64};
use wardens_ballot::public::public_values;
use wardens_protocol::package::Package;

use crate::field::K;
use crate::linear::{c_over_n, g_degree_identity, ulin_identity};
use crate::mle::{eq_closed_form, evaluate_k_at_k, prefix_mle_at};
use crate::pcs::merkle::eval_round;
use crate::pcs::{Pcs, Point};
use crate::prover::{Prover, VerifyError, k_unit};
use crate::statement::ballot::{
    BALLOT_ZC_DEGREE, ZC_G_DEGREE, ZC_T_S, ZcFShape, zc_f_act, zc_f_closure, zc_p_act,
    zc_p_closure, zc_s_act, zc_s_closure,
};
use crate::statement::claims::{
    ZcRecord, build_claims, build_h_claims, mask_k_offsets, widths_for, zc_f_column_blocks,
    zc_p_column_blocks, zc_s_column_blocks, zc_t_column_blocks,
};
use crate::statement::linmap::{log_y, m_tilde_at_closed_form, y_tilde_at};
use crate::statement::lookup::{
    ht_act, ht_table_column, sc_sum_closure, zc_g_closure, zc_t_closure,
};
use crate::sumcheck::{self, SumcheckTrace};
use crate::transcript::Transcript;
use crate::wire::Binding;
use crate::zerocheck::gamma_powers;

/// What a verification exposed, for an outer verifier that replays the sumchecks:
/// every sumcheck in transcript order (`ZC-F`, `ZC-P` if `unique`, `ZC-S`, `ZC-G`, `ZC-T`,
/// `SC-SUM`, and `collapse` with a multilinear backend), with its rounds and challenges.
#[derive(Clone, Debug, Default)]
pub struct VerifyRecord {
    pub sumchecks: Vec<SumcheckTrace>,
}

impl<P: Pcs> Prover<P> {
    /// Verifies `bytes` against `pkg` and `weight`.
    pub fn verify(&self, pkg: &Package, weight: u64, bytes: &[u8]) -> Result<(), VerifyError> {
        self.verify_inner(pkg, weight, bytes, false).map(|_| ())
    }

    /// `verify`, returning what the aggregate proof re-checks. Same acceptance, same cost.
    pub fn verify_recorded(
        &self,
        pkg: &Package,
        weight: u64,
        bytes: &[u8],
    ) -> Result<VerifyRecord, VerifyError> {
        self.verify_inner(pkg, weight, bytes, true)
    }

    fn verify_inner(
        &self,
        pkg: &Package,
        weight: u64,
        bytes: &[u8],
        record: bool,
    ) -> Result<VerifyRecord, VerifyError> {
        let pv = public_values(&self.params, pkg, weight)
            .map_err(|e| VerifyError::Policy(e.to_string()))?;
        let proof = crate::prover::decode::<P>(self.profile, bytes)?;
        let expected = crate::wire::expected_lengths(&self.layout, &self.params.mode);
        crate::wire::check_lengths(&proof, &expected)?;
        let big_n = self.layout.n;
        let log_n = big_n.trailing_zeros() as usize;

        let commit_w = proof.commit_w.clone();
        let commit_h = proof.commit_h.clone();

        let mut tp = Transcript::new(self.profile);
        if record {
            tp.start_recording();
        }
        tp.observe_statement(&pv);
        tp.observe_commitment(&commit_w);

        // Mask sums per ZC (five, or four when `!unique_values`), then ρ.
        let expect_p = self.params.mode.unique_values;
        let n_zc = if expect_p { 6 } else { 5 };
        if proof.mask_sums.len() != n_zc {
            return Err(VerifyError::ZeroCheck("mask_sums arity"));
        }
        let mask_sums: Vec<K> = proof
            .mask_sums
            .iter()
            .map(|wk| wk.into_k().ok_or(VerifyError::CommitDecode))
            .collect::<Result<_, _>>()?;
        for m in &mask_sums {
            tp.observe_k(*m);
        }
        let ly = log_y(&self.layout);
        let rho: Vec<K> = tp.sample_k_vec(ly);

        // Walk the first three zero-checks in order F, (P), S.
        let shape = ZcFShape::new(&self.params.mode);
        let fb = self.layout.v.len.trailing_zeros() as usize;
        let sb = self.layout.s.len.trailing_zeros() as usize;
        let pb = self.layout.dif.map(|b| b.len.trailing_zeros() as usize);
        let widths = widths_for(&self.layout, &self.params.mode);
        let (_, p_base_k, s_base_k) = mask_k_offsets(&self.layout, &self.params.mode);

        let mut zc_idx = 0usize;
        let zc_f_active = crate::groups::on("ZC-F");
        let zc_f_nc = shape.num_constraints();
        let zc_f_rec = verify_zc(
            &proof,
            &mut tp,
            b"ZC-F",
            b"ZC-F-sc",
            fb,
            BALLOT_ZC_DEGREE,
            shape.num_cols(),
            shape.num_constraints(),
            mask_sums.first().copied().unwrap_or(K::ZERO),
            move |cols: &[K]| {
                if zc_f_active {
                    zc_f_closure(&self.params.mode)(cols)
                } else {
                    vec![K::ZERO; zc_f_nc]
                }
            },
            zc_f_act_lifted(&self.layout),
            zc_idx,
            zc_f_column_blocks(&self.layout, &self.params.mode),
            0,
        )?;
        zc_idx += 1;

        let zc_p_rec = if expect_p {
            let pb_val = pb.unwrap_or(0);
            let zc_p_active = crate::groups::on("ZC-P");
            let rec = verify_zc(
                &proof,
                &mut tp,
                b"ZC-P",
                b"ZC-P-sc",
                pb_val,
                BALLOT_ZC_DEGREE,
                2,
                1,
                mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
                move |cols: &[K]| {
                    if zc_p_active {
                        zc_p_closure()(cols)
                    } else {
                        vec![K::ZERO]
                    }
                },
                zc_p_act_lifted(&self.layout).unwrap_or(Act::Table(Vec::new())),
                zc_idx,
                zc_p_column_blocks(&self.layout).unwrap_or_default(),
                p_base_k,
            )?;
            zc_idx += 1;
            Some(rec)
        } else {
            None
        };

        let zc_s_active = crate::groups::on("ZC-S");
        let zc_s_rec = verify_zc(
            &proof,
            &mut tp,
            b"ZC-S",
            b"ZC-S-sc",
            sb,
            BALLOT_ZC_DEGREE,
            1,
            1,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
            move |cols: &[K]| {
                if zc_s_active {
                    zc_s_closure()(cols)
                } else {
                    vec![K::ZERO]
                }
            },
            zc_s_act_lifted(&self.layout),
            zc_idx,
            zc_s_column_blocks(&self.layout),
            s_base_k,
        )?;
        zc_idx += 1;

        // α, then commit_h, then ZC-G and ZC-T.
        let alpha: K = tp.sample_k();
        tp.observe_commitment(&commit_h);

        // ZC-G over the `log N − 1` group variables: `(h_lo + u·h_hi)(α − w_e)(α − w_o) = 1`
        // on the live R groups.
        let zc_g_active = crate::groups::on("ZC-G");
        let zc_g_rec = verify_zc(
            &proof,
            &mut tp,
            b"ZC-G",
            b"ZC-G-sc",
            log_n - 1,
            ZC_G_DEGREE,
            4,
            1,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
            zc_g_closure(alpha, zc_g_active),
            Act::Prefix(self.layout.r.live / 2),
            zc_idx,
            vec![],
            widths.l_off,
        )?;
        zc_idx += 1;

        // ZC-T has a public T column. Verify it by pulling T̃(σ_T) directly and checking it
        // against the prover's final_evals[2]; the closure keeps all three columns.
        let zc_t_active = crate::groups::on("ZC-T");
        let zc_t_rec = verify_zc_t(
            &proof,
            &mut tp,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
            zc_idx,
            &self.layout,
            alpha,
            widths.t_off,
            zc_t_active,
        )?;
        zc_idx += 1;

        // SC-SUM: the lookup sum over the pairs, claimed as `S` and tied to the HT entries by
        // the prefix claim on `h`.
        let lookup_sum = proof.lookup_sum.into_k().ok_or(VerifyError::CommitDecode)?;
        let sc_sum_rec = verify_sc_sum(
            &proof,
            &mut tp,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
            zc_idx,
            &self.layout,
            alpha,
            widths.sum_off,
            crate::groups::on("SC-SUM"),
            lookup_sum,
        )?;

        // ζ_1, δ_R, γ_M, γ_R, then one γ_m per w-claim, then one per h-claim.
        let zeta1: Vec<K> = tp.sample_k_vec(log_n);
        let delta_r = proof.delta_r.into_k().ok_or(VerifyError::CommitDecode)?;
        tp.observe_k(delta_r);
        let gamma_m: K = tp.sample_k();
        let gamma_r: K = tp.sample_k();
        let w_claims = build_claims(
            &self.layout,
            &self.params.mode,
            weight,
            &zc_f_rec,
            zc_p_rec.as_ref(),
            &zc_s_rec,
            &zc_g_rec,
            &zc_t_rec,
            &sc_sum_rec,
        )?;
        let h_claims = build_h_claims(&self.layout, &zc_g_rec, &zc_t_rec, &sc_sum_rec, lookup_sum);
        let gammas_w: Vec<K> = (0..w_claims.len()).map(|_| tp.sample_k()).collect();
        let gammas_h: Vec<K> = (0..h_claims.len()).map(|_| tp.sample_k()).collect();
        // C = γ_M·ỹ(ρ) + Σ γ_m_w·c_m + Σ γ_m_h·c_m + γ_R·δ_R.
        let mut big_c = crate::prover::map_value(gamma_m, y_tilde_at(&self.params, &pv, &rho))
            + gamma_r * delta_r;
        for (gi, c) in gammas_w.iter().zip(w_claims.iter()) {
            big_c += *gi * c.value();
        }
        for (gi, c) in gammas_h.iter().zip(h_claims.iter()) {
            big_c += *gi * c.value();
        }

        // Opened values -> K.
        let p_w_z = proof.opened_round1[0]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        let p_r0_z = proof.opened_round1[1]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        let p_r1_z = proof.opened_round1[2]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        let p_h_z = proof.opened_round2[0]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        let p_r_z = p_r0_z + k_unit() * p_r1_z;

        let (commit_qg, opened_qg, c_g) = match &proof.binding {
            Binding::Multilinear { rounds_flat } => {
                // Collapse sumcheck (STATEMENT.md "Checks" §U-LIN-ML): fold the round
                // polynomials from C to a claim at r, check it against the opened values
                // weighted by the claims' MLEs at r, then open every column at r.
                tp.label(b"collapse");
                let mut claim = big_c;
                let mut r_point: Vec<K> = Vec::with_capacity(log_n);
                let mut rounds: Vec<Vec<K>> = Vec::with_capacity(log_n);
                for chunk in rounds_flat.as_chunks::<3>().0 {
                    let mut h = [K::ZERO; 3];
                    for (dst, wk) in h.iter_mut().zip(chunk.iter()) {
                        *dst = wk.into_k().ok_or(VerifyError::CommitDecode)?;
                    }
                    if crate::groups::on("U-LIN-ML") && h[0] + h[1] != claim {
                        return Err(VerifyError::IdentityFailed);
                    }
                    for v in h {
                        tp.observe_k(v);
                    }
                    let r: K = tp.sample_k();
                    claim = eval_round(&h, r);
                    r_point.push(r);
                    rounds.push(h.to_vec());
                }
                tp.record(SumcheckTrace {
                    label: b"collapse",
                    degree: 2,
                    claim: big_c,
                    rounds,
                    challenges: r_point.clone(),
                    final_value: claim,
                });
                let mut a_w = crate::prover::map_value(
                    gamma_m,
                    m_tilde_at_closed_form(
                        &self.params,
                        &self.matrix,
                        &self.layout,
                        &rho,
                        &r_point,
                        weight,
                    ),
                );
                for (gi, c) in gammas_w.iter().zip(w_claims.iter()) {
                    a_w += *gi * c.evaluate_at(&r_point);
                }
                let mut a_h = K::ZERO;
                for (gi, c) in gammas_h.iter().zip(h_claims.iter()) {
                    a_h += *gi * c.evaluate_at(&r_point);
                }
                let a_r = gamma_r * eq_closed_form(&zeta1, &r_point);
                if crate::groups::on("U-LIN-ML") && claim != a_w * p_w_z + a_h * p_h_z + a_r * p_r_z
                {
                    return Err(VerifyError::IdentityFailed);
                }
                let mmcs_seed = *b"vocdoni-wardens sumcheck verify\0";
                let pcs = P::new(self.profile, mmcs_seed);
                pcs.verify(
                    &[
                        (commit_w, vec![p_w_z, p_r0_z, p_r1_z]),
                        (commit_h, vec![p_h_z]),
                    ],
                    log_n,
                    &Point::Multilinear(r_point),
                    &proof.pcs_opening,
                    tp.inner(),
                )?;
                return Ok(VerifyRecord {
                    sumchecks: tp.take_record(),
                });
            }
            Binding::Univariate {
                commit_qg,
                opened_qg,
                g_top,
            } => (commit_qg.clone(), *opened_qg, *g_top),
        };
        tp.observe_commitment(&commit_qg);
        // Degree witness c on the transcript before ζ (STATEMENT.md "Transcript"): binds
        // the g_degree_identity check to the shared challenger state.
        let c_g = c_g.into_k().ok_or(VerifyError::CommitDecode)?;
        tp.observe_k(c_g);
        let zeta: K = tp.sample_k();
        let q0_z = opened_qg[0].into_k().ok_or(VerifyError::CommitDecode)?;
        let q1_z = opened_qg[1].into_k().ok_or(VerifyError::CommitDecode)?;
        let g0_z = opened_qg[2].into_k().ok_or(VerifyError::CommitDecode)?;
        let g1_z = opened_qg[3].into_k().ok_or(VerifyError::CommitDecode)?;
        let s0_z = opened_qg[4].into_k().ok_or(VerifyError::CommitDecode)?;
        let s1_z = opened_qg[5].into_k().ok_or(VerifyError::CommitDecode)?;
        let q_z = q0_z + k_unit() * q1_z;
        let g_z = g0_z + k_unit() * g1_z;
        let s_z = s0_z + k_unit() * s1_z;

        let c_n = c_over_n(big_c, big_n);

        // E_W(ζ) precomputations.
        let inv_n = K::from_u64(big_n as u64)
            .try_inverse()
            .ok_or(VerifyError::IdentityFailed)?;
        let zeta_n = zeta.exp_u64(big_n as u64);
        let mut prod = K::ONE;
        let mut z_star = Vec::with_capacity(log_n);
        for k in 0..log_n {
            let pw = zeta.exp_power_of_2(k);
            let inv = pw.try_inverse().ok_or(VerifyError::IdentityFailed)?;
            let two_plus = K::TWO + inv;
            prod *= two_plus;
            z_star
                .push((K::ONE + inv) * two_plus.try_inverse().ok_or(VerifyError::IdentityFailed)?);
        }

        // a_w(ζ) = γ_M·E_M(ζ) + Σ γ_m_w·E_{A_m}(ζ) via the closed form.
        let one_minus_zn = K::ONE - zeta_n;
        let m_tilde_half = {
            let two_inv = K::TWO.try_inverse().ok_or(VerifyError::IdentityFailed)?;
            let half = vec![two_inv; log_n];
            m_tilde_at_closed_form(
                &self.params,
                &self.matrix,
                &self.layout,
                &rho,
                &half,
                weight,
            )
        };
        let m_tilde_zstar = m_tilde_at_closed_form(
            &self.params,
            &self.matrix,
            &self.layout,
            &rho,
            &z_star,
            weight,
        );
        let sum_m = K::from_u64(big_n as u64) * m_tilde_half;
        let e_m_z = inv_n * (one_minus_zn * sum_m + zeta_n * prod * m_tilde_zstar);
        let mut a_w_z = crate::prover::map_value(gamma_m, e_m_z);
        for (gi, c) in gammas_w.iter().zip(w_claims.iter()) {
            let sum_c = c.sum();
            let tilde = c.evaluate_at(&z_star);
            let e_c = inv_n * (one_minus_zn * sum_c + zeta_n * prod * tilde);
            a_w_z += *gi * e_c;
        }

        // a_h(ζ) = Σ γ_m_h·E_{B_m}(ζ).
        let mut a_h_z = K::ZERO;
        for (gi, c) in gammas_h.iter().zip(h_claims.iter()) {
            let sum_c = c.sum();
            let tilde = c.evaluate_at(&z_star);
            let e_c = inv_n * (one_minus_zn * sum_c + zeta_n * prod * tilde);
            a_h_z += *gi * e_c;
        }

        // a_R(ζ) closed form for W_R = γ_R·eq(ζ_1, ·): sum = γ_R, Ã(z*) = γ_R·eq(ζ_1, z*).
        let eq_z1_zstar = eq_closed_form(&zeta1, &z_star);
        let a_r_z = inv_n * (one_minus_zn * gamma_r + zeta_n * prod * gamma_r * eq_z1_zstar);
        if !ulin_identity(
            a_w_z,
            p_w_z,
            a_h_z,
            p_h_z,
            a_r_z,
            p_r_z,
            q_z,
            g_z,
            c_n,
            zeta,
            big_n as u64,
        ) {
            return Err(VerifyError::IdentityFailed);
        }
        // Degree gate: s = (Y²·g) mod Z_H with c = g_{N−2}; the PCS bounds deg s ≤ N, so
        // s(ζ) = ζ²·g(ζ) − c·Z_H(ζ) forces deg g ≤ N − 2 (STATEMENT.md "Checks" §U-LIN).
        if crate::groups::on("U-LIN-DEG") && !g_degree_identity(s_z, g_z, c_g, zeta, big_n as u64) {
            return Err(VerifyError::IdentityFailed);
        }

        // PCS verify over all three rounds (the verifier's salt seed is never used).
        let mmcs_seed = *b"vocdoni-wardens sumcheck verify\0";
        let pcs = P::new(self.profile, mmcs_seed);
        pcs.verify(
            &[
                (commit_w, vec![p_w_z, p_r0_z, p_r1_z]),
                (commit_h, vec![p_h_z]),
                (commit_qg, vec![q0_z, q1_z, g0_z, g1_z, s0_z, s1_z]),
            ],
            log_n,
            &Point::Mobius(zeta),
            &proof.pcs_opening,
            tp.inner(),
        )?;
        Ok(VerifyRecord {
            sumchecks: tp.take_record(),
        })
    }
}

/// Decode and verify one zero-check from the proof. Returns the record used to build U-LIN
/// claims on `w` (STATEMENT.md "Checks").
#[allow(clippy::too_many_arguments)]
fn verify_zc<P: Pcs, C: Fn(&[K]) -> Vec<K>>(
    proof: &crate::wire::Proof<P>,
    tp: &mut Transcript,
    label_outer: &'static [u8],
    label_sumcheck: &'static [u8],
    s: usize,
    d_total: usize,
    n_cols: usize,
    m_constraints: usize,
    mask_sum: K,
    constraint: C,
    act: Act,
    zc_idx: usize,
    columns: Vec<crate::statement::layout::Block>,
    mask_base_k: usize,
) -> Result<ZcRecord, VerifyError> {
    tp.label(label_outer);
    let tau: Vec<K> = tp.sample_k_vec(s);
    let gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let wire_zc = proof
        .zero_checks
        .get(zc_idx)
        .ok_or(VerifyError::ZeroCheck("missing zc"))?;
    let rounds = decode_rounds(wire_zc, s, d_total)?;
    let final_evals = decode_final_evals(wire_zc)?;
    let g_at_sigma = wire_zc
        .g_at_sigma
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    let final_value = wire_zc
        .sumcheck_final_value
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    // ZC-G passes no column blocks (its claim points are built directly).
    if (!columns.is_empty() && columns.len() != n_cols) || final_evals.len() != n_cols {
        return Err(VerifyError::ZeroCheck("column count mismatch"));
    }
    let claim = lambda * mask_sum;
    let sc_proof = sumcheck::Proof {
        rounds,
        final_value,
    };
    let sigma = sumcheck::verify(&sc_proof, claim, s, d_total, tp, label_sumcheck)
        .map_err(|_| map_zc_err(label_outer))?;
    // Recompute the expected final value using the real σ (zerocheck final-value equation).
    let eq_s = eq_closed_form(&tau, &sigma);
    let act_at_sigma = act.at(&sigma);
    let cs = constraint(&final_evals);
    let gp = gamma_powers(gamma, m_constraints);
    if cs.len() != gp.len() {
        return Err(VerifyError::ZeroCheck("constraint count"));
    }
    let mut c_sum = K::ZERO;
    for (&g, &cm) in gp.iter().zip(cs.iter()) {
        c_sum += g * cm;
    }
    let expected = eq_s * act_at_sigma * c_sum + lambda * g_at_sigma;
    if expected != final_value {
        return Err(map_zc_err(label_outer));
    }
    for e in &final_evals {
        tp.observe_k(*e);
    }
    Ok(ZcRecord {
        sigma,
        final_evals,
        mask_sum,
        g_at_sigma,
        columns,
        mask_base_k,
        mask_s: s,
        mask_d: d_total,
    })
}

/// The public activity indicator of a zero-check, evaluated at `σ` (STATEMENT.md "Checks"
/// §ZC-G): a small table for the ballot blocks, or the prefix of the `R` rows in closed
/// form for ZC-G, so the verifier never materialises the `N`-long indicator.
enum Act {
    Table(Vec<K>),
    Prefix(usize),
}

impl Act {
    fn at(&self, sigma: &[K]) -> K {
        match self {
            Act::Table(t) => evaluate_k_at_k(t, sigma),
            Act::Prefix(len) => prefix_mle_at(sigma, *len),
        }
    }
}

/// ZC-T special verifier over `[ht_lo, ht_hi, mu, T]`. The public T column is evaluated from
/// the lookup table; the prover's `final_evals[3]` is compared to T̃(σ_T) (STATEMENT.md
/// "Checks" §ZC-T).
#[allow(clippy::too_many_arguments)]
fn verify_zc_t<P: Pcs>(
    proof: &crate::wire::Proof<P>,
    tp: &mut Transcript,
    mask_sum: K,
    zc_idx: usize,
    layout: &crate::statement::layout::Layout,
    alpha: K,
    mask_base_k: usize,
    active: bool,
) -> Result<ZcRecord, VerifyError> {
    tp.label(b"ZC-T");
    let s = ZC_T_S;
    let tau: Vec<K> = tp.sample_k_vec(s);
    let _gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let wire_zc = proof
        .zero_checks
        .get(zc_idx)
        .ok_or(VerifyError::ZeroCheck("missing zc"))?;
    let rounds = decode_rounds(wire_zc, s, BALLOT_ZC_DEGREE)?;
    let final_evals = decode_final_evals(wire_zc)?;
    let g_at_sigma = wire_zc
        .g_at_sigma
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    let final_value = wire_zc
        .sumcheck_final_value
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    if final_evals.len() != 4 {
        return Err(VerifyError::ZeroCheck("ZC-T column count"));
    }
    let claim = lambda * mask_sum;
    let sc_proof = sumcheck::Proof {
        rounds,
        final_value,
    };
    let sigma = sumcheck::verify(&sc_proof, claim, s, BALLOT_ZC_DEGREE, tp, b"ZC-T-sc")
        .map_err(|_| VerifyError::ZeroCheck("ZC-T"))?;
    // `act_T` and the public `T` column are the HT block's (STATEMENT.md "Checks" §ZC-T); the
    // verifier builds both locally (the block is small) and checks the prover's `T` value
    // against `T̃(σ_T)` before the closure consumes it.
    let eq_s = eq_closed_form(&tau, &sigma);
    let act_at_sigma = evaluate_k_at_k(&ht_act(layout.ht.len), &sigma);
    let t_eval = evaluate_k_at_k(&ht_table_column(layout.ht.len), &sigma);
    if final_evals.get(3).copied().unwrap_or(K::ZERO) != t_eval {
        return Err(VerifyError::ZeroCheck("ZC-T T col"));
    }
    let cs: Vec<K> = zc_t_closure(alpha, active)(&final_evals);
    let gp = gamma_powers(_gamma, 1);
    if cs.len() != gp.len() {
        return Err(VerifyError::ZeroCheck("ZC-T constraint count"));
    }
    let mut c_sum = K::ZERO;
    for (&g, &cm) in gp.iter().zip(cs.iter()) {
        c_sum += g * cm;
    }
    let expected = eq_s * act_at_sigma * c_sum + lambda * g_at_sigma;
    if expected != final_value {
        return Err(VerifyError::ZeroCheck("ZC-T"));
    }
    for e in &final_evals {
        tp.observe_k(*e);
    }
    Ok(ZcRecord {
        sigma,
        final_evals,
        mask_sum,
        g_at_sigma,
        columns: zc_t_column_blocks(layout),
        mask_base_k,
        mask_s: s,
        mask_d: BALLOT_ZC_DEGREE,
    })
}

/// SC-SUM verifier (STATEMENT.md "Checks" §SC-SUM): a plain sum (no `eq` weight) over the
/// `log N − 1` group variables with the claim `S + λ·G_S`, `S` read from the wire and
/// absorbed as the first message of the check.
#[allow(clippy::too_many_arguments)]
fn verify_sc_sum<P: Pcs>(
    proof: &crate::wire::Proof<P>,
    tp: &mut Transcript,
    mask_sum: K,
    zc_idx: usize,
    layout: &crate::statement::layout::Layout,
    alpha: K,
    mask_base_k: usize,
    active: bool,
    lookup_sum: K,
) -> Result<ZcRecord, VerifyError> {
    let s = layout.n.trailing_zeros() as usize - 1;
    tp.label(b"SC-SUM");
    tp.observe_k(lookup_sum);
    let gamma: K = tp.sample_k();
    let lambda: K = tp.sample_k();
    let wire_zc = proof
        .zero_checks
        .get(zc_idx)
        .ok_or(VerifyError::ZeroCheck("missing zc"))?;
    let rounds = decode_rounds(wire_zc, s, BALLOT_ZC_DEGREE)?;
    let final_evals = decode_final_evals(wire_zc)?;
    let g_at_sigma = wire_zc
        .g_at_sigma
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    let final_value = wire_zc
        .sumcheck_final_value
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    if final_evals.len() != 4 {
        return Err(VerifyError::ZeroCheck("SC-SUM column count"));
    }
    let claim_base = if active { lookup_sum } else { K::ZERO };
    let claim = claim_base + lambda * mask_sum;
    let sc_proof = sumcheck::Proof {
        rounds,
        final_value,
    };
    let sigma = sumcheck::verify(&sc_proof, claim, s, BALLOT_ZC_DEGREE, tp, b"SC-SUM-sc")
        .map_err(|_| VerifyError::ZeroCheck("SC-SUM"))?;
    let act_at_sigma = Act::Prefix(layout.r.live / 2).at(&sigma);
    let constraint = sc_sum_closure(alpha, active);
    let zp = crate::zerocheck::ZeroCheckProof {
        sumcheck: sc_proof,
        final_evals: final_evals.clone(),
    };
    crate::zerocheck::final_check(
        &zp,
        K::ONE,
        gamma,
        constraint,
        1,
        lambda,
        g_at_sigma,
        act_at_sigma,
    )
    .map_err(|_| VerifyError::ZeroCheck("SC-SUM"))?;
    for e in &final_evals {
        tp.observe_k(*e);
    }
    Ok(ZcRecord {
        sigma,
        final_evals,
        mask_sum,
        g_at_sigma,
        columns: vec![],
        mask_base_k,
        mask_s: s,
        mask_d: BALLOT_ZC_DEGREE,
    })
}

fn zc_f_act_lifted(layout: &crate::statement::layout::Layout) -> Act {
    Act::Table(zc_f_act(layout).into_iter().map(K::from).collect())
}

fn zc_p_act_lifted(layout: &crate::statement::layout::Layout) -> Option<Act> {
    zc_p_act(layout).map(|v| Act::Table(v.into_iter().map(K::from).collect()))
}

fn zc_s_act_lifted(layout: &crate::statement::layout::Layout) -> Act {
    Act::Table(zc_s_act(layout).into_iter().map(K::from).collect())
}

fn decode_rounds(
    wire_zc: &crate::wire::WireZeroCheck,
    s: usize,
    d_total: usize,
) -> Result<Vec<crate::sumcheck::Round>, VerifyError> {
    let d1 = d_total + 1;
    if wire_zc.rounds_flat.len() != s * d1 {
        return Err(VerifyError::ZeroCheck("rounds len"));
    }
    let mut out = Vec::with_capacity(s);
    for i in 0..s {
        let mut evals = Vec::with_capacity(d1);
        for j in 0..d1 {
            let wk = wire_zc
                .rounds_flat
                .get(i * d1 + j)
                .copied()
                .ok_or(VerifyError::ZeroCheck("rounds idx"))?;
            evals.push(wk.into_k().ok_or(VerifyError::CommitDecode)?);
        }
        out.push(crate::sumcheck::Round { evals });
    }
    Ok(out)
}

fn decode_final_evals(wire_zc: &crate::wire::WireZeroCheck) -> Result<Vec<K>, VerifyError> {
    wire_zc
        .final_evals
        .iter()
        .map(|wk| wk.into_k().ok_or(VerifyError::CommitDecode))
        .collect()
}

fn map_zc_err(label: &'static [u8]) -> VerifyError {
    match label {
        b"ZC-F" => VerifyError::ZeroCheck("ZC-F"),
        b"ZC-P" => VerifyError::ZeroCheck("ZC-P"),
        b"ZC-S" => VerifyError::ZeroCheck("ZC-S"),
        b"ZC-G" => VerifyError::ZeroCheck("ZC-G"),
        b"ZC-T" => VerifyError::ZeroCheck("ZC-T"),
        _ => VerifyError::ZeroCheck("ZC"),
    }
}

// --- Split verifier for the WHIR backend (STATEMENT.md §API) ----------------------------

use crate::field::F;
use crate::pcs::whir::{
    WhirAlgebra, WhirAlgebraRound, WhirPcs, WhirSink, whir_algebra_from_record,
};
use crate::record::{
    BallotRecord, CollapseSlot, RECORD_VERSION, RecordLayout, SumcheckSlot, WORDS_PER_K, WhirSlots,
};
use crate::wire::WireK;

/// The verifier split over the WHIR backend: `verify_record` performs every non-algebraic
/// check of `verify_inner` in transcript order and fills a `BallotRecord`; `verify_algebra`
/// runs the remaining algebraic identities from it. `verify` remains the reference.
impl Prover<WhirPcs> {
    /// Decode, shape, transcript, grinding and Merkle (STATEMENT.md §API). Returns the
    /// record with header slot `0`; `set_slot` writes it for the aggregator.
    pub fn verify_record(
        &self,
        pkg: &Package,
        weight: u64,
        bytes: &[u8],
    ) -> Result<BallotRecord, VerifyError> {
        let pv = public_values(&self.params, pkg, weight)
            .map_err(|e| VerifyError::Policy(e.to_string()))?;
        let proof = crate::prover::decode::<WhirPcs>(self.profile, bytes)?;
        let expected = crate::wire::expected_lengths(&self.layout, &self.params.mode);
        crate::wire::check_lengths(&proof, &expected)?;
        let big_n = self.layout.n;
        let log_n = big_n.trailing_zeros() as usize;

        let rl = RecordLayout::new(&self.layout, self.profile, &self.params.mode);
        let mut rec = BallotRecord::new_zeroed(rl.total);
        write_header(&mut rec, self.profile.version, &pv, weight);

        let mut tp = Transcript::new(self.profile);
        tp.observe_statement(&pv);
        tp.observe_commitment(&proof.commit_w);

        let expect_p = self.params.mode.unique_values;
        let n_zc = if expect_p { 6 } else { 5 };
        if proof.mask_sums.len() != n_zc {
            return Err(VerifyError::ZeroCheck("mask_sums arity"));
        }
        let mask_sums: Vec<K> = proof
            .mask_sums
            .iter()
            .map(|wk| wk.into_k().ok_or(VerifyError::CommitDecode))
            .collect::<Result<_, _>>()?;
        write_k_slice(rec.words_mut(), &rl.mask_sums, &mask_sums);
        for m in &mask_sums {
            tp.observe_k(*m);
        }
        let ly = log_y(&self.layout);
        let rho: Vec<K> = tp.sample_k_vec(ly);
        write_k_slice(rec.words_mut(), &rl.rho, &rho);

        let shape = ZcFShape::new(&self.params.mode);
        let fb = self.layout.v.len.trailing_zeros() as usize;
        let sb = self.layout.s.len.trailing_zeros() as usize;
        let pb = self.layout.dif.map(|b| b.len.trailing_zeros() as usize);

        let mut zc_idx = 0usize;
        // ZC-F: outer label, τ, γ, λ, decode rounds/final_evals, replay sumcheck transcript
        // without algebra, observe final_evals; claim = λ·mask_sum.
        record_sumcheck_slot(
            &proof,
            &mut tp,
            &mut rec,
            &rl.zc_f,
            b"ZC-F",
            b"ZC-F-sc",
            fb,
            BALLOT_ZC_DEGREE,
            shape.num_cols(),
            zc_idx,
            mask_sums.first().copied().unwrap_or(K::ZERO),
        )?;
        zc_idx += 1;

        if let Some(slot_p) = rl.zc_p.as_ref() {
            let pb_val = pb.unwrap_or(0);
            record_sumcheck_slot(
                &proof,
                &mut tp,
                &mut rec,
                slot_p,
                b"ZC-P",
                b"ZC-P-sc",
                pb_val,
                BALLOT_ZC_DEGREE,
                2,
                zc_idx,
                mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
            )?;
            zc_idx += 1;
        } else if expect_p {
            return Err(VerifyError::ZeroCheck("ZC-P"));
        }

        record_sumcheck_slot(
            &proof,
            &mut tp,
            &mut rec,
            &rl.zc_s,
            b"ZC-S",
            b"ZC-S-sc",
            sb,
            BALLOT_ZC_DEGREE,
            1,
            zc_idx,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
        )?;
        zc_idx += 1;

        let alpha: K = tp.sample_k();
        write_k(rec.words_mut(), rl.alpha_after_s, alpha);
        tp.observe_commitment(&proof.commit_h);

        record_sumcheck_slot(
            &proof,
            &mut tp,
            &mut rec,
            &rl.zc_g,
            b"ZC-G",
            b"ZC-G-sc",
            log_n - 1,
            ZC_G_DEGREE,
            4,
            zc_idx,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
        )?;
        zc_idx += 1;

        // ZC-T: s = ZC_T_S, then τ/γ/λ; the same slot shape. Label "ZC-T", sumcheck label
        // "ZC-T-sc" (see `verify_zc_t`).
        record_sumcheck_slot(
            &proof,
            &mut tp,
            &mut rec,
            &rl.zc_t,
            b"ZC-T",
            b"ZC-T-sc",
            ZC_T_S,
            BALLOT_ZC_DEGREE,
            4,
            zc_idx,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
        )?;
        zc_idx += 1;

        // SC-SUM: samples no τ, absorbs `S = lookup_sum` before sampling γ, λ; the initial
        // claim is `S_base + λ·mask_sum` with `S_base = S` when SC-SUM is on (STATEMENT.md
        // "Checks" §SC-SUM).
        let lookup_sum = proof.lookup_sum.into_k().ok_or(VerifyError::CommitDecode)?;
        write_k(rec.words_mut(), rl.s_before_sum, lookup_sum);
        let s_base = if crate::groups::on("SC-SUM") {
            lookup_sum
        } else {
            K::ZERO
        };
        record_sc_sum_slot(
            &proof,
            &mut tp,
            &mut rec,
            &rl.sc_sum,
            log_n - 1,
            BALLOT_ZC_DEGREE,
            zc_idx,
            mask_sums.get(zc_idx).copied().unwrap_or(K::ZERO),
            lookup_sum,
            s_base,
        )?;

        // ζ_1, δ_R, γ_M, γ_R in transcript order.
        let zeta1: Vec<K> = tp.sample_k_vec(log_n);
        write_k_slice(rec.words_mut(), &rl.zeta1, &zeta1);
        let delta_r = proof.delta_r.into_k().ok_or(VerifyError::CommitDecode)?;
        write_k(rec.words_mut(), rl.delta_r, delta_r);
        tp.observe_k(delta_r);
        let gamma_m: K = tp.sample_k();
        write_k(rec.words_mut(), rl.gamma_m, gamma_m);
        let gamma_r: K = tp.sample_k();
        write_k(rec.words_mut(), rl.gamma_r, gamma_r);

        let n_w = rl.gammas_w.len() / WORDS_PER_K;
        let gammas_w: Vec<K> = (0..n_w).map(|_| tp.sample_k()).collect();
        write_k_slice(rec.words_mut(), &rl.gammas_w, &gammas_w);
        let n_h = rl.gammas_h.len() / WORDS_PER_K;
        let gammas_h: Vec<K> = (0..n_h).map(|_| tp.sample_k()).collect();
        write_k_slice(rec.words_mut(), &rl.gammas_h, &gammas_h);

        // Opened values: p_w_z, p_r0_z, p_r1_z, p_h_z (STATEMENT.md §Checks §U-LIN-ML).
        let p_w_z = proof.opened_round1[0]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        let p_r0_z = proof.opened_round1[1]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        let p_r1_z = proof.opened_round1[2]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        let p_h_z = proof.opened_round2[0]
            .into_k()
            .ok_or(VerifyError::CommitDecode)?;
        write_k(rec.words_mut(), rl.p_w_z, p_w_z);
        write_k(rec.words_mut(), rl.p_r0_z, p_r0_z);
        write_k(rec.words_mut(), rl.p_r1_z, p_r1_z);
        write_k(rec.words_mut(), rl.p_h_z, p_h_z);

        // Collapse: per round, decode h, observe it, sample r; no algebra. The record
        // stores rounds round-major (3 K per round) and challenges in draw order.
        let rounds_flat = match &proof.binding {
            crate::wire::Binding::Multilinear { rounds_flat } => rounds_flat,
            crate::wire::Binding::Univariate { .. } => return Err(VerifyError::IdentityFailed),
        };
        tp.label(b"collapse");
        let mut r_point: Vec<K> = Vec::with_capacity(log_n);
        for (i, chunk) in rounds_flat.as_chunks::<3>().0.iter().enumerate() {
            let mut h = [K::ZERO; 3];
            for (dst, wk) in h.iter_mut().zip(chunk.iter()) {
                *dst = wk.into_k().ok_or(VerifyError::CommitDecode)?;
            }
            write_k_triple_at(rec.words_mut(), &rl.collapse, i, &h);
            for v in h {
                tp.observe_k(v);
            }
            let r: K = tp.sample_k();
            write_k_at(rec.words_mut(), &rl.collapse, i, r);
            r_point.push(r);
        }

        // ỹ(ρ): computed here so the record carries its canonical word (the aggregate
        // verifier reads it without re-running `y_tilde_at`).
        let y_rho = y_tilde_at(&self.params, &pv, &rho);
        write_k(rec.words_mut(), rl.y_tilde_rho, y_rho);

        // WHIR walk with `check = false`: every derived value goes to the record; only the
        // algebraic checks are skipped.
        let mmcs_seed = *b"vocdoni-wardens sumcheck verify\0";
        let pcs = WhirPcs::new(self.profile, mmcs_seed);
        let inputs = [
            (proof.commit_w.clone(), vec![p_w_z, p_r0_z, p_r1_z]),
            (proof.commit_h.clone(), vec![p_h_z]),
        ];
        let mut sink = RecordSink {
            words: rec.words_mut(),
            layout: &rl.whir,
        };
        pcs.walk(
            &inputs,
            log_n,
            &crate::pcs::Point::Multilinear(r_point),
            &proof.pcs_opening,
            tp.inner(),
            &mut sink,
            false,
        )?;
        Ok(rec)
    }

    /// Algebraic identities from `rec`, in transcript order (STATEMENT.md §API).
    pub fn verify_algebra(&self, rec: &BallotRecord) -> Result<(), VerifyError> {
        let big_n = self.layout.n;
        let log_n = big_n.trailing_zeros() as usize;
        let rl = RecordLayout::new(&self.layout, self.profile, &self.params.mode);
        if rec.len() != rl.total {
            return Err(VerifyError::Wire(crate::wire::WireError::LengthMismatch {
                what: "record words",
                expected: rl.total,
                got: rec.len(),
            }));
        }
        let header = rec.header().ok_or(VerifyError::CommitDecode)?;
        if header.version != u64::from(RECORD_VERSION)
            || header.profile_byte != u64::from(self.profile.version)
        {
            return Err(VerifyError::CommitDecode);
        }

        let mask_sums = rec.mask_sums(&rl);
        let shape = ZcFShape::new(&self.params.mode);
        let widths = widths_for(&self.layout, &self.params.mode);
        let (_, p_base_k, s_base_k) = mask_k_offsets(&self.layout, &self.params.mode);

        // ZC-F
        let zc_f_active = crate::groups::on("ZC-F");
        let zc_f_nc = shape.num_constraints();
        let zc_f_rec = check_zc_slot(
            rec,
            &rl.zc_f,
            b"ZC-F",
            shape.num_cols(),
            zc_f_nc,
            mask_sums.first().copied().unwrap_or(K::ZERO),
            zc_f_column_blocks(&self.layout, &self.params.mode),
            0,
            BALLOT_ZC_DEGREE,
            Act::Table(
                crate::statement::ballot::zc_f_act(&self.layout)
                    .into_iter()
                    .map(K::from)
                    .collect(),
            ),
            move |cols: &[K]| {
                if zc_f_active {
                    zc_f_closure(&self.params.mode)(cols)
                } else {
                    vec![K::ZERO; zc_f_nc]
                }
            },
        )?;
        let zc_p_rec = if let Some(slot_p) = rl.zc_p.as_ref() {
            let zc_p_active = crate::groups::on("ZC-P");
            Some(check_zc_slot(
                rec,
                slot_p,
                b"ZC-P",
                2,
                1,
                mask_sums.get(1).copied().unwrap_or(K::ZERO),
                zc_p_column_blocks(&self.layout).unwrap_or_default(),
                p_base_k,
                BALLOT_ZC_DEGREE,
                zc_p_act_lifted(&self.layout).unwrap_or(Act::Table(Vec::new())),
                move |cols: &[K]| {
                    if zc_p_active {
                        zc_p_closure()(cols)
                    } else {
                        vec![K::ZERO]
                    }
                },
            )?)
        } else {
            None
        };
        let zc_s_idx = if rl.zc_p.is_some() { 2 } else { 1 };
        let zc_s_active = crate::groups::on("ZC-S");
        let zc_s_rec = check_zc_slot(
            rec,
            &rl.zc_s,
            b"ZC-S",
            1,
            1,
            mask_sums.get(zc_s_idx).copied().unwrap_or(K::ZERO),
            zc_s_column_blocks(&self.layout),
            s_base_k,
            BALLOT_ZC_DEGREE,
            zc_s_act_lifted(&self.layout),
            move |cols: &[K]| {
                if zc_s_active {
                    zc_s_closure()(cols)
                } else {
                    vec![K::ZERO]
                }
            },
        )?;

        let alpha = rec
            .k_at(rl.alpha_after_s)
            .ok_or(VerifyError::CommitDecode)?;

        let zc_g_idx = zc_s_idx + 1;
        let zc_g_active = crate::groups::on("ZC-G");
        let zc_g_rec = check_zc_slot(
            rec,
            &rl.zc_g,
            b"ZC-G",
            4,
            1,
            mask_sums.get(zc_g_idx).copied().unwrap_or(K::ZERO),
            vec![],
            widths.l_off,
            ZC_G_DEGREE,
            Act::Prefix(self.layout.r.live / 2),
            zc_g_closure(alpha, zc_g_active),
        )?;

        // ZC-T: the same slot, plus the T̃(σ_T) check against `final_evals[3]`.
        let zc_t_idx = zc_g_idx + 1;
        let zc_t_active = crate::groups::on("ZC-T");
        let zc_t_rec = check_zc_t_slot(
            rec,
            &rl.zc_t,
            mask_sums.get(zc_t_idx).copied().unwrap_or(K::ZERO),
            &self.layout,
            alpha,
            widths.t_off,
            zc_t_active,
        )?;

        // SC-SUM.
        let sc_sum_idx = zc_t_idx + 1;
        let lookup_sum = rec.k_at(rl.s_before_sum).ok_or(VerifyError::CommitDecode)?;
        let sc_sum_active = crate::groups::on("SC-SUM");
        let sc_sum_rec = check_sc_sum_slot(
            rec,
            &rl.sc_sum,
            mask_sums.get(sc_sum_idx).copied().unwrap_or(K::ZERO),
            &self.layout,
            alpha,
            widths.sum_off,
            sc_sum_active,
            lookup_sum,
        )?;

        // Claims.
        let weight = header.weight;
        let w_claims = build_claims(
            &self.layout,
            &self.params.mode,
            weight,
            &zc_f_rec,
            zc_p_rec.as_ref(),
            &zc_s_rec,
            &zc_g_rec,
            &zc_t_rec,
            &sc_sum_rec,
        )?;
        let h_claims = build_h_claims(&self.layout, &zc_g_rec, &zc_t_rec, &sc_sum_rec, lookup_sum);
        if w_claims.len() * WORDS_PER_K != rl.gammas_w.len()
            || h_claims.len() * WORDS_PER_K != rl.gammas_h.len()
        {
            return Err(VerifyError::IdentityFailed);
        }

        let zeta1 = decode_k_slice(rec, &rl.zeta1)?;
        let delta_r = rec.k_at(rl.delta_r).ok_or(VerifyError::CommitDecode)?;
        let gamma_m = rec.k_at(rl.gamma_m).ok_or(VerifyError::CommitDecode)?;
        let gamma_r = rec.k_at(rl.gamma_r).ok_or(VerifyError::CommitDecode)?;
        let gammas_w = decode_k_slice(rec, &rl.gammas_w)?;
        let gammas_h = decode_k_slice(rec, &rl.gammas_h)?;
        let y_rho = rec.y_tilde_rho(&rl).ok_or(VerifyError::CommitDecode)?;
        let p_w_z = rec.k_at(rl.p_w_z).ok_or(VerifyError::CommitDecode)?;
        let p_r0_z = rec.k_at(rl.p_r0_z).ok_or(VerifyError::CommitDecode)?;
        let p_r1_z = rec.k_at(rl.p_r1_z).ok_or(VerifyError::CommitDecode)?;
        let p_h_z = rec.k_at(rl.p_h_z).ok_or(VerifyError::CommitDecode)?;
        let p_r_z = p_r0_z + k_unit() * p_r1_z;

        // C = γ_M·ỹ(ρ) + Σ γ·c + γ_R·δ_R.
        let mut big_c = crate::prover::map_value(gamma_m, y_rho) + gamma_r * delta_r;
        for (gi, c) in gammas_w.iter().zip(w_claims.iter()) {
            big_c += *gi * c.value();
        }
        for (gi, c) in gammas_h.iter().zip(h_claims.iter()) {
            big_c += *gi * c.value();
        }

        // Collapse: per-round consistency and the final identity (STATEMENT.md §U-LIN-ML).
        let rho = rec.rho(&rl);
        let collapse_rounds = decode_k_slice(rec, &rl.collapse.rounds)?;
        let collapse_challenges = decode_k_slice(rec, &rl.collapse.challenges)?;
        if collapse_rounds.len() != 3 * log_n || collapse_challenges.len() != log_n {
            return Err(VerifyError::IdentityFailed);
        }
        let mut claim = big_c;
        let mut r_point: Vec<K> = Vec::with_capacity(log_n);
        for i in 0..log_n {
            let base = i * 3;
            let h0 = collapse_rounds.get(base).copied().unwrap_or(K::ZERO);
            let h1 = collapse_rounds.get(base + 1).copied().unwrap_or(K::ZERO);
            let h2 = collapse_rounds.get(base + 2).copied().unwrap_or(K::ZERO);
            if crate::groups::on("U-LIN-ML") && h0 + h1 != claim {
                return Err(VerifyError::IdentityFailed);
            }
            let r = collapse_challenges.get(i).copied().unwrap_or(K::ZERO);
            claim = eval_round(&[h0, h1, h2], r);
            r_point.push(r);
        }
        let mut a_w = crate::prover::map_value(
            gamma_m,
            m_tilde_at_closed_form(
                &self.params,
                &self.matrix,
                &self.layout,
                &rho,
                &r_point,
                weight,
            ),
        );
        for (gi, c) in gammas_w.iter().zip(w_claims.iter()) {
            a_w += *gi * c.evaluate_at(&r_point);
        }
        let mut a_h = K::ZERO;
        for (gi, c) in gammas_h.iter().zip(h_claims.iter()) {
            a_h += *gi * c.evaluate_at(&r_point);
        }
        let a_r = gamma_r * eq_closed_form(&zeta1, &r_point);
        if crate::groups::on("U-LIN-ML") && claim != a_w * p_w_z + a_h * p_h_z + a_r * p_r_z {
            return Err(VerifyError::IdentityFailed);
        }

        // WHIR algebra from the record (STATEMENT.md §PCS backends §WHIR).
        let claimed = [p_w_z, p_r0_z, p_r1_z, p_h_z];
        let beta = rec.k_at(rl.whir.beta).ok_or(VerifyError::CommitDecode)?;
        let ood0_points =
            decode_k_array::<{ crate::config::OOD_SAMPLES }>(rec, &rl.whir.ood0_points)?;
        let ood0_answers =
            decode_k_array::<{ crate::config::OOD_SAMPLES }>(rec, &rl.whir.ood0_answers)?;
        let gamma0 = rec.k_at(rl.whir.gamma0).ok_or(VerifyError::CommitDecode)?;

        let mut round_arrays: Vec<WhirRoundArrays> = Vec::with_capacity(rl.whir.rounds.len());
        for rd in &rl.whir.rounds {
            let sumcheck_k = decode_k_slice(rec, &rd.sumcheck_rounds)?;
            let folding = decode_k_slice(rec, &rd.folding_challenges)?;
            let ood_points = if rd.ood_points.is_empty() {
                None
            } else {
                Some(decode_k_array::<{ crate::config::OOD_SAMPLES }>(
                    rec,
                    &rd.ood_points,
                )?)
            };
            let ood_answers = if rd.ood_answers.is_empty() {
                None
            } else {
                Some(decode_k_array::<{ crate::config::OOD_SAMPLES }>(
                    rec,
                    &rd.ood_answers,
                )?)
            };
            let mut y_q: Vec<F> = Vec::with_capacity(rd.query_points.len());
            for i in rd.query_points.clone() {
                let w = *rec.words.get(i).ok_or(VerifyError::CommitDecode)?;
                y_q.push(F::from_u64(w));
            }
            let v_q = decode_k_slice(rec, &rd.query_values)?;
            let gamma = rd
                .gamma
                .map(|at| rec.k_at(at).ok_or(VerifyError::CommitDecode))
                .transpose()?;
            let triples: Vec<[K; 3]> = sumcheck_k
                .chunks(3)
                .map(|c| {
                    let mut h = [K::ZERO; 3];
                    for (dst, src) in h.iter_mut().zip(c.iter()) {
                        *dst = *src;
                    }
                    h
                })
                .collect();
            round_arrays.push(WhirRoundArrays {
                sumcheck: triples,
                folding,
                ood_points,
                ood_answers,
                y_q,
                v_q,
                gamma,
            });
        }
        let final_poly = decode_k_slice(rec, &rl.whir.final_poly)?;
        let alg_rounds: Vec<WhirAlgebraRound<'_>> = round_arrays
            .iter()
            .map(|r| WhirAlgebraRound {
                sumcheck: &r.sumcheck,
                folding_challenges: &r.folding,
                ood_points: r.ood_points.as_ref(),
                ood_answers: r.ood_answers.as_ref(),
                y_q: &r.y_q,
                v_q: &r.v_q,
                gamma: r.gamma,
            })
            .collect();
        let alg = WhirAlgebra {
            claimed: &claimed,
            point: &r_point,
            beta,
            ood0_points: &ood0_points,
            ood0_answers: &ood0_answers,
            gamma0,
            rounds: alg_rounds,
            final_poly: &final_poly,
        };
        whir_algebra_from_record(&self.profile, log_n, &alg)?;
        Ok(())
    }
}

/// Owned arrays the WHIR algebra replay borrows from; keeps `WhirAlgebraRound`'s lifetime
/// tied to a single scope.
struct WhirRoundArrays {
    sumcheck: Vec<[K; 3]>,
    folding: Vec<K>,
    ood_points: Option<[K; crate::config::OOD_SAMPLES]>,
    ood_answers: Option<[K; crate::config::OOD_SAMPLES]>,
    y_q: Vec<F>,
    v_q: Vec<K>,
    gamma: Option<K>,
}

fn write_header(rec: &mut BallotRecord, profile_version: u8, pv: &[u64], weight: u64) {
    let words = rec.words_mut();
    if let Some(w) = words.get_mut(0) {
        *w = u64::from(RECORD_VERSION);
    }
    if let Some(w) = words.get_mut(1) {
        *w = u64::from(profile_version);
    }
    // 16 statement words: 8 paramsDigest then 8 pkgDigest (`Transcript::observe_statement`).
    for i in 0..16 {
        if let (Some(dst), Some(&v)) = (words.get_mut(2 + i), pv.get(i)) {
            *dst = v;
        }
    }
    if let Some(w) = words.get_mut(18) {
        *w = weight;
    }
    // Slot stays 0: the aggregator writes it with `set_slot`.
}

fn write_k(words: &mut [u64], at: usize, v: K) {
    let wk = WireK::from_k(v);
    if let Some(dst) = words.get_mut(at) {
        *dst = wk.a;
    }
    if let Some(dst) = words.get_mut(at + 1) {
        *dst = wk.b;
    }
}

fn write_k_slice(words: &mut [u64], range: &core::ops::Range<usize>, vs: &[K]) {
    for (i, v) in vs.iter().enumerate() {
        write_k(words, range.start + i * WORDS_PER_K, *v);
    }
}

// A WHIR sink that writes every derived value into the record in transcript order.
struct RecordSink<'a> {
    words: &'a mut [u64],
    layout: &'a WhirSlots,
}

impl<'a> WhirSink for RecordSink<'a> {
    fn beta(&mut self, beta: K) {
        write_k(self.words, self.layout.beta, beta);
    }
    fn ood0(
        &mut self,
        points: &[K; crate::config::OOD_SAMPLES],
        answers: &[K; crate::config::OOD_SAMPLES],
    ) {
        write_k_slice(self.words, &self.layout.ood0_points, points);
        write_k_slice(self.words, &self.layout.ood0_answers, answers);
    }
    fn gamma0(&mut self, v: K) {
        write_k(self.words, self.layout.gamma0, v);
    }
    fn round_poly(&mut self, round: usize, step: usize, h: [K; 3], r: K) {
        if let Some(slot) = self.layout.rounds.get(round) {
            let base = slot.sumcheck_rounds.start + step * 3 * WORDS_PER_K;
            write_k(self.words, base, h[0]);
            write_k(self.words, base + WORDS_PER_K, h[1]);
            write_k(self.words, base + 2 * WORDS_PER_K, h[2]);
            let r_at = slot.folding_challenges.start + step * WORDS_PER_K;
            write_k(self.words, r_at, r);
        }
    }
    fn ood(
        &mut self,
        round: usize,
        points: &[K; crate::config::OOD_SAMPLES],
        answers: &[K; crate::config::OOD_SAMPLES],
    ) {
        if let Some(slot) = self.layout.rounds.get(round) {
            write_k_slice(self.words, &slot.ood_points, points);
            write_k_slice(self.words, &slot.ood_answers, answers);
        }
    }
    fn query(&mut self, round: usize, y_q: &[F], v_q: &[K]) {
        if let Some(slot) = self.layout.rounds.get(round) {
            for (i, y) in y_q.iter().enumerate() {
                if let Some(dst) = self.words.get_mut(slot.query_points.start + i) {
                    *dst = y.as_canonical_u64();
                }
            }
            write_k_slice(self.words, &slot.query_values, v_q);
        }
    }
    fn gamma(&mut self, round: usize, v: K) {
        if let Some(slot) = self.layout.rounds.get(round)
            && let Some(at) = slot.gamma
        {
            write_k(self.words, at, v);
        }
    }
    fn final_poly(&mut self, poly: &[K]) {
        write_k_slice(self.words, &self.layout.final_poly, poly);
    }
}

fn write_k_triple_at(words: &mut [u64], slot: &CollapseSlot, i: usize, h: &[K; 3]) {
    let base = slot.rounds.start + i * 3 * WORDS_PER_K;
    write_k(words, base, h[0]);
    write_k(words, base + WORDS_PER_K, h[1]);
    write_k(words, base + 2 * WORDS_PER_K, h[2]);
}

fn write_k_at(words: &mut [u64], slot: &CollapseSlot, i: usize, r: K) {
    write_k(words, slot.challenges.start + i * WORDS_PER_K, r);
}

fn decode_k_slice(
    rec: &BallotRecord,
    range: &core::ops::Range<usize>,
) -> Result<Vec<K>, VerifyError> {
    let mut out = Vec::with_capacity(range.len() / WORDS_PER_K);
    let mut i = range.start;
    while i + 1 < range.end {
        out.push(rec.k_at(i).ok_or(VerifyError::CommitDecode)?);
        i += WORDS_PER_K;
    }
    Ok(out)
}

fn decode_k_array<const N: usize>(
    rec: &BallotRecord,
    range: &core::ops::Range<usize>,
) -> Result<[K; N], VerifyError> {
    let mut out = [K::ZERO; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = rec
            .k_at(range.start + idx * WORDS_PER_K)
            .ok_or(VerifyError::CommitDecode)?;
    }
    Ok(out)
}

// Writes one zero-check slot by replaying its transcript; the sumcheck consistency and
// final_value checks are not run (they are `verify_algebra`'s).
#[allow(clippy::too_many_arguments)]
fn record_sumcheck_slot<P: Pcs>(
    proof: &crate::wire::Proof<P>,
    tp: &mut Transcript,
    rec: &mut BallotRecord,
    slot: &SumcheckSlot,
    label_outer: &'static [u8],
    label_sumcheck: &'static [u8],
    s: usize,
    d_total: usize,
    n_cols: usize,
    zc_idx: usize,
    mask_sum: K,
) -> Result<(), VerifyError> {
    tp.label(label_outer);
    let tau: Vec<K> = tp.sample_k_vec(s);
    write_k_slice(rec.words_mut(), &slot.tau, &tau);
    let gamma: K = tp.sample_k();
    write_k(rec.words_mut(), slot.gamma, gamma);
    let lambda: K = tp.sample_k();
    write_k(rec.words_mut(), slot.lambda, lambda);
    let wire_zc = proof
        .zero_checks
        .get(zc_idx)
        .ok_or(VerifyError::ZeroCheck("missing zc"))?;
    let rounds = decode_rounds(wire_zc, s, d_total)?;
    let final_evals = decode_final_evals(wire_zc)?;
    let g_at_sigma = wire_zc
        .g_at_sigma
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    let final_value = wire_zc
        .sumcheck_final_value
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    if final_evals.len() != n_cols {
        return Err(VerifyError::ZeroCheck("column count mismatch"));
    }
    // Write initial claim: λ·mask_sum for every zero-check (STATEMENT.md §Checks).
    let initial_claim = lambda * mask_sum;
    write_k(rec.words_mut(), slot.initial_claim, initial_claim);

    // Replay the sumcheck transcript without running its algebra.
    tp.label(label_sumcheck);
    tp.observe_k(initial_claim);
    let mut sigma: Vec<K> = Vec::with_capacity(s);
    for (i, round) in rounds.iter().enumerate() {
        for (j, e) in round.evals.iter().enumerate() {
            tp.observe_k(*e);
            write_k(
                rec.words_mut(),
                slot.round_evals.start + (i * (d_total + 1) + j) * WORDS_PER_K,
                *e,
            );
        }
        let r = tp.sample_k();
        sigma.push(r);
    }
    tp.observe_k(final_value);
    write_k_slice(rec.words_mut(), &slot.sigma, &sigma);
    write_k(rec.words_mut(), slot.final_value, final_value);

    write_k_slice(rec.words_mut(), &slot.final_evals, &final_evals);
    write_k(rec.words_mut(), slot.g_sigma, g_at_sigma);

    for e in &final_evals {
        tp.observe_k(*e);
    }
    Ok(())
}

// SC-SUM does not sample τ; it observes `lookup_sum`, then samples γ and λ (STATEMENT.md
// §Checks §SC-SUM). The initial claim is `S_base + λ·mask_sum`.
#[allow(clippy::too_many_arguments)]
fn record_sc_sum_slot<P: Pcs>(
    proof: &crate::wire::Proof<P>,
    tp: &mut Transcript,
    rec: &mut BallotRecord,
    slot: &SumcheckSlot,
    s: usize,
    d_total: usize,
    zc_idx: usize,
    mask_sum: K,
    lookup_sum: K,
    s_base: K,
) -> Result<(), VerifyError> {
    tp.label(b"SC-SUM");
    tp.observe_k(lookup_sum);
    let gamma: K = tp.sample_k();
    write_k(rec.words_mut(), slot.gamma, gamma);
    let lambda: K = tp.sample_k();
    write_k(rec.words_mut(), slot.lambda, lambda);
    let wire_zc = proof
        .zero_checks
        .get(zc_idx)
        .ok_or(VerifyError::ZeroCheck("missing zc"))?;
    let rounds = decode_rounds(wire_zc, s, d_total)?;
    let final_evals = decode_final_evals(wire_zc)?;
    let g_at_sigma = wire_zc
        .g_at_sigma
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    let final_value = wire_zc
        .sumcheck_final_value
        .into_k()
        .ok_or(VerifyError::CommitDecode)?;
    if final_evals.len() != 4 {
        return Err(VerifyError::ZeroCheck("SC-SUM column count"));
    }
    let initial_claim = s_base + lambda * mask_sum;
    write_k(rec.words_mut(), slot.initial_claim, initial_claim);

    tp.label(b"SC-SUM-sc");
    tp.observe_k(initial_claim);
    let mut sigma: Vec<K> = Vec::with_capacity(s);
    for (i, round) in rounds.iter().enumerate() {
        for (j, e) in round.evals.iter().enumerate() {
            tp.observe_k(*e);
            write_k(
                rec.words_mut(),
                slot.round_evals.start + (i * (d_total + 1) + j) * WORDS_PER_K,
                *e,
            );
        }
        let r = tp.sample_k();
        sigma.push(r);
    }
    tp.observe_k(final_value);
    write_k_slice(rec.words_mut(), &slot.sigma, &sigma);
    write_k(rec.words_mut(), slot.final_value, final_value);

    write_k_slice(rec.words_mut(), &slot.final_evals, &final_evals);
    write_k(rec.words_mut(), slot.g_sigma, g_at_sigma);

    for e in &final_evals {
        tp.observe_k(*e);
    }
    Ok(())
}

// Algebraic check of one recorded zero-check (STATEMENT.md §Checks). Matches `verify_zc`'s
// identity: `eq(τ,σ)·act(σ)·Σ γ^m·C_m(final_evals) + λ·g(σ) == final_value`, plus the
// sumcheck consistency (sum01 per round and `interpolate == final_value`).
#[allow(clippy::too_many_arguments)]
fn check_zc_slot<C: Fn(&[K]) -> Vec<K>>(
    rec: &BallotRecord,
    slot: &SumcheckSlot,
    label: &'static [u8],
    n_cols: usize,
    m_constraints: usize,
    mask_sum: K,
    columns: Vec<crate::statement::layout::Block>,
    mask_base_k: usize,
    d_total: usize,
    act: Act,
    constraint: C,
) -> Result<ZcRecord, VerifyError> {
    let tau = decode_k_slice(rec, &slot.tau)?;
    let s = tau.len();
    let lambda = rec.k_at(slot.lambda).ok_or(VerifyError::CommitDecode)?;
    let gamma = rec.k_at(slot.gamma).ok_or(VerifyError::CommitDecode)?;
    let initial_claim = rec
        .k_at(slot.initial_claim)
        .ok_or(VerifyError::CommitDecode)?;
    let expected_initial = lambda * mask_sum;
    if initial_claim != expected_initial {
        return Err(map_zc_err(label));
    }
    let round_evals = decode_k_slice(rec, &slot.round_evals)?;
    if round_evals.len() != s * (d_total + 1) {
        return Err(map_zc_err(label));
    }
    let sigma = decode_k_slice(rec, &slot.sigma)?;
    if sigma.len() != s {
        return Err(map_zc_err(label));
    }
    let final_value = rec
        .k_at(slot.final_value)
        .ok_or(VerifyError::CommitDecode)?;
    let final_evals = decode_k_slice(rec, &slot.final_evals)?;
    if final_evals.len() != n_cols {
        return Err(VerifyError::ZeroCheck("column count mismatch"));
    }
    let g_at_sigma = rec.k_at(slot.g_sigma).ok_or(VerifyError::CommitDecode)?;

    let mut expected = initial_claim;
    for i in 0..s {
        let base = i * (d_total + 1);
        let e0 = round_evals.get(base).copied().unwrap_or(K::ZERO);
        let e1 = round_evals.get(base + 1).copied().unwrap_or(K::ZERO);
        if e0 + e1 != expected {
            return Err(map_zc_err(label));
        }
        let Some(evals) = round_evals.get(base..base + d_total + 1) else {
            return Err(map_zc_err(label));
        };
        let r = sigma.get(i).copied().unwrap_or(K::ZERO);
        expected = crate::sumcheck::interpolate(evals, r);
    }
    if expected != final_value {
        return Err(map_zc_err(label));
    }

    let eq_s = eq_closed_form(&tau, &sigma);
    let act_at_sigma = act.at(&sigma);
    let cs = constraint(&final_evals);
    let gp = gamma_powers(gamma, m_constraints);
    if cs.len() != gp.len() {
        return Err(VerifyError::ZeroCheck("constraint count"));
    }
    let mut c_sum = K::ZERO;
    for (&g, &cm) in gp.iter().zip(cs.iter()) {
        c_sum += g * cm;
    }
    let expected_fv = eq_s * act_at_sigma * c_sum + lambda * g_at_sigma;
    if expected_fv != final_value {
        return Err(map_zc_err(label));
    }
    Ok(ZcRecord {
        sigma,
        final_evals,
        mask_sum,
        g_at_sigma,
        columns,
        mask_base_k,
        mask_s: s,
        mask_d: d_total,
    })
}

fn check_zc_t_slot(
    rec: &BallotRecord,
    slot: &SumcheckSlot,
    mask_sum: K,
    layout: &crate::statement::layout::Layout,
    alpha: K,
    mask_base_k: usize,
    active: bool,
) -> Result<ZcRecord, VerifyError> {
    let s = ZC_T_S;
    let tau = decode_k_slice(rec, &slot.tau)?;
    if tau.len() != s {
        return Err(VerifyError::ZeroCheck("ZC-T"));
    }
    let lambda = rec.k_at(slot.lambda).ok_or(VerifyError::CommitDecode)?;
    let gamma = rec.k_at(slot.gamma).ok_or(VerifyError::CommitDecode)?;
    let initial_claim = rec
        .k_at(slot.initial_claim)
        .ok_or(VerifyError::CommitDecode)?;
    if initial_claim != lambda * mask_sum {
        return Err(VerifyError::ZeroCheck("ZC-T"));
    }
    let round_evals = decode_k_slice(rec, &slot.round_evals)?;
    if round_evals.len() != s * (BALLOT_ZC_DEGREE + 1) {
        return Err(VerifyError::ZeroCheck("ZC-T"));
    }
    let sigma = decode_k_slice(rec, &slot.sigma)?;
    if sigma.len() != s {
        return Err(VerifyError::ZeroCheck("ZC-T"));
    }
    let final_value = rec
        .k_at(slot.final_value)
        .ok_or(VerifyError::CommitDecode)?;
    let final_evals = decode_k_slice(rec, &slot.final_evals)?;
    if final_evals.len() != 4 {
        return Err(VerifyError::ZeroCheck("ZC-T column count"));
    }
    let g_at_sigma = rec.k_at(slot.g_sigma).ok_or(VerifyError::CommitDecode)?;

    let mut expected = initial_claim;
    for i in 0..s {
        let base = i * (BALLOT_ZC_DEGREE + 1);
        let e0 = round_evals.get(base).copied().unwrap_or(K::ZERO);
        let e1 = round_evals.get(base + 1).copied().unwrap_or(K::ZERO);
        if e0 + e1 != expected {
            return Err(VerifyError::ZeroCheck("ZC-T"));
        }
        let Some(evals) = round_evals.get(base..base + BALLOT_ZC_DEGREE + 1) else {
            return Err(VerifyError::ZeroCheck("ZC-T"));
        };
        let r = sigma.get(i).copied().unwrap_or(K::ZERO);
        expected = crate::sumcheck::interpolate(evals, r);
    }
    if expected != final_value {
        return Err(VerifyError::ZeroCheck("ZC-T"));
    }

    let eq_s = eq_closed_form(&tau, &sigma);
    let act_at_sigma = evaluate_k_at_k(&ht_act(layout.ht.len), &sigma);
    let t_eval = evaluate_k_at_k(&ht_table_column(layout.ht.len), &sigma);
    if final_evals.get(3).copied().unwrap_or(K::ZERO) != t_eval {
        return Err(VerifyError::ZeroCheck("ZC-T T col"));
    }
    let cs = zc_t_closure(alpha, active)(&final_evals);
    let gp = gamma_powers(gamma, 1);
    if cs.len() != gp.len() {
        return Err(VerifyError::ZeroCheck("ZC-T constraint count"));
    }
    let mut c_sum = K::ZERO;
    for (&g, &cm) in gp.iter().zip(cs.iter()) {
        c_sum += g * cm;
    }
    let expected_fv = eq_s * act_at_sigma * c_sum + lambda * g_at_sigma;
    if expected_fv != final_value {
        return Err(VerifyError::ZeroCheck("ZC-T"));
    }
    Ok(ZcRecord {
        sigma,
        final_evals,
        mask_sum,
        g_at_sigma,
        columns: zc_t_column_blocks(layout),
        mask_base_k,
        mask_s: s,
        mask_d: BALLOT_ZC_DEGREE,
    })
}

#[allow(clippy::too_many_arguments)]
fn check_sc_sum_slot(
    rec: &BallotRecord,
    slot: &SumcheckSlot,
    mask_sum: K,
    layout: &crate::statement::layout::Layout,
    alpha: K,
    mask_base_k: usize,
    active: bool,
    lookup_sum: K,
) -> Result<ZcRecord, VerifyError> {
    let s = layout.n.trailing_zeros() as usize - 1;
    // SC-SUM never samples τ; the slot is reserved for layout uniformity and must stay zero.
    if slot
        .tau
        .clone()
        .any(|at| rec.words.get(at).copied().unwrap_or(0) != 0)
    {
        return Err(VerifyError::ZeroCheck("SC-SUM"));
    }
    let lambda = rec.k_at(slot.lambda).ok_or(VerifyError::CommitDecode)?;
    let gamma = rec.k_at(slot.gamma).ok_or(VerifyError::CommitDecode)?;
    let initial_claim = rec
        .k_at(slot.initial_claim)
        .ok_or(VerifyError::CommitDecode)?;
    let claim_base = if active { lookup_sum } else { K::ZERO };
    if initial_claim != claim_base + lambda * mask_sum {
        return Err(VerifyError::ZeroCheck("SC-SUM"));
    }
    let round_evals = decode_k_slice(rec, &slot.round_evals)?;
    if round_evals.len() != s * (BALLOT_ZC_DEGREE + 1) {
        return Err(VerifyError::ZeroCheck("SC-SUM"));
    }
    let sigma = decode_k_slice(rec, &slot.sigma)?;
    if sigma.len() != s {
        return Err(VerifyError::ZeroCheck("SC-SUM"));
    }
    let final_value = rec
        .k_at(slot.final_value)
        .ok_or(VerifyError::CommitDecode)?;
    let final_evals = decode_k_slice(rec, &slot.final_evals)?;
    if final_evals.len() != 4 {
        return Err(VerifyError::ZeroCheck("SC-SUM column count"));
    }
    let g_at_sigma = rec.k_at(slot.g_sigma).ok_or(VerifyError::CommitDecode)?;

    let mut expected = initial_claim;
    for i in 0..s {
        let base = i * (BALLOT_ZC_DEGREE + 1);
        let e0 = round_evals.get(base).copied().unwrap_or(K::ZERO);
        let e1 = round_evals.get(base + 1).copied().unwrap_or(K::ZERO);
        if e0 + e1 != expected {
            return Err(VerifyError::ZeroCheck("SC-SUM"));
        }
        let Some(evals) = round_evals.get(base..base + BALLOT_ZC_DEGREE + 1) else {
            return Err(VerifyError::ZeroCheck("SC-SUM"));
        };
        let r = sigma.get(i).copied().unwrap_or(K::ZERO);
        expected = crate::sumcheck::interpolate(evals, r);
    }
    if expected != final_value {
        return Err(VerifyError::ZeroCheck("SC-SUM"));
    }

    let act_at_sigma = Act::Prefix(layout.r.live / 2).at(&sigma);
    let constraint = sc_sum_closure(alpha, active);
    let zp = crate::zerocheck::ZeroCheckProof {
        sumcheck: crate::sumcheck::Proof {
            rounds: round_evals
                .chunks(BALLOT_ZC_DEGREE + 1)
                .map(|evals| crate::sumcheck::Round {
                    evals: evals.to_vec(),
                })
                .collect(),
            final_value,
        },
        final_evals: final_evals.clone(),
    };
    crate::zerocheck::final_check(
        &zp,
        K::ONE,
        gamma,
        constraint,
        1,
        lambda,
        g_at_sigma,
        act_at_sigma,
    )
    .map_err(|_| VerifyError::ZeroCheck("SC-SUM"))?;
    Ok(ZcRecord {
        sigma,
        final_evals,
        mask_sum,
        g_at_sigma,
        columns: vec![],
        mask_base_k,
        mask_s: s,
        mask_d: BALLOT_ZC_DEGREE,
    })
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::testing::fixture_with_census;

    use crate::prover::SumcheckProver;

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
    fn verify_refuses_garbage_bytes_without_panic() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, _) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(0),
        );
        let p = SumcheckProver::new(f.policy.clone()).unwrap();
        assert!(p.verify(&pkg, 7, &[]).is_err());
    }

    // --- Split verifier: transcript-consistent tampers through the test-only hooks ------
    //
    // These hooks (`prover::with_tamper`, `prover::with_h_tamper`, `pcs::whir::with_tamper`)
    // are `cfg(test)`, so these tests live in the `src/` unit-test module (not `tests/`).
    // For each hook the reference `verify` and the split's
    // `verify_record -> verify_algebra` must return the same error variant, and
    // `verify_record` alone must accept the tampered proof (the refusal is algebraic).
    use crate::pcs::whir::{self as whir, WhirPcs};
    use crate::prover::{self, Prover, VerifyError};
    use p3_field::PrimeCharacteristicRing as _;
    use std::mem::discriminant;

    fn whir_prover(f: &std::sync::Arc<wardens_ballot::testing::Fixture>) -> Prover<WhirPcs> {
        Prover::<WhirPcs>::with_profile(f.policy.clone(), crate::config::WHIR_B16).unwrap()
    }

    fn split_tamper_check(
        p: &Prover<WhirPcs>,
        pkg: &wardens_protocol::package::Package,
        weight: u64,
        bytes: &[u8],
    ) {
        let legacy = p.verify(pkg, weight, bytes).expect_err("legacy refuses");
        let split_record = p.verify_record(pkg, weight, bytes).expect("record builds");
        let split_algebra = p
            .verify_algebra(&split_record)
            .expect_err("algebra refuses");
        assert_eq!(
            discriminant(&legacy),
            discriminant(&split_algebra),
            "same variant: legacy {legacy:?} split {split_algebra:?}",
        );
    }

    /// Tamper the ballot witness so ZC-F's final equation refuses; the transcript matches
    /// what the prover absorbed, so `verify_record` (transcript + Merkle only) accepts.
    #[test]
    fn split_refuses_zc_s_tamper_like_legacy_and_record_accepts() {
        let mode = BallotMode {
            min_value_sum: 4,
            max_value_sum: 72,
            ..bench_mode()
        };
        let f = fixture_with_census(5, 3, mode, 10, 4, 4, 0xAB_00);
        let p = whir_prover(&f);
        let votes: Vec<u64> = vec![1u64; 8];
        let (_, pkg, w) = f.ballot(0, &votes, 1, &mut StdRng::seed_from_u64(1));
        let bytes = prover::with_tamper(
            Box::new(|wv, l| {
                if l.cost_bits > 0
                    && let Some(cell) = wv.get_mut(l.s.offset + 1)
                {
                    *cell += crate::field::F::ONE;
                }
            }),
            || p.prove(&pkg, &w, 1).expect("prove with clo tamper"),
        );
        // Legacy refuses with a collapse identity failure on this fixture.
        let err = p.verify(&pkg, 1, &bytes).expect_err("legacy refuses");
        assert!(matches!(err, VerifyError::IdentityFailed));
        split_tamper_check(&p, &pkg, 1, &bytes);
    }

    /// `h`-tamper: swap one `h(g)` for the wrong inverse so ZC-G refuses. Legacy returns
    /// `ZeroCheck("ZC-G")`; the split returns the same variant.
    #[test]
    fn split_refuses_h_tamper_like_legacy() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 4, 4, 0xAB_01);
        let p = whir_prover(&f);
        let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
        let (_, pkg, w) = f.ballot(0, &votes, 7, &mut StdRng::seed_from_u64(2));
        let bytes = prover::with_h_tamper(
            Box::new(|h, _l, _w, _alpha| {
                if let Some(c) = h.get_mut(0) {
                    *c += crate::field::F::ONE;
                }
            }),
            || p.prove(&pkg, &w, 7).expect("prove with h tamper"),
        );
        split_tamper_check(&p, &pkg, 7, &bytes);
        // `verify_record` (no algebra) accepts the tampered proof: the transcript, Merkle
        // paths and grinding still close on the honest prover's bytes.
        let _rec = p
            .verify_record(&pkg, 7, &bytes)
            .expect("verify_record accepts transcript-consistent tamper");
    }

    /// WHIR `LastLayer`: the final polynomial check refuses. Legacy returns
    /// `Pcs(Verify("final poly"))`; the split's algebra returns the same; `verify_record`
    /// accepts the tamper.
    #[test]
    fn split_refuses_whir_last_layer_like_legacy() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 4, 4, 0xAB_02);
        let p = whir_prover(&f);
        let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
        let (_, pkg, w) = f.ballot(0, &votes, 7, &mut StdRng::seed_from_u64(3));
        let bytes = whir::with_tamper(whir::Tamper::LastLayer, || {
            p.prove(&pkg, &w, 7).expect("prove")
        });
        let legacy = p.verify(&pkg, 7, &bytes).expect_err("legacy refuses");
        assert!(matches!(
            legacy,
            VerifyError::Pcs(crate::pcs::PcsError::Verify("final poly"))
        ));
        split_tamper_check(&p, &pkg, 7, &bytes);
        let _rec = p
            .verify_record(&pkg, 7, &bytes)
            .expect("verify_record accepts LastLayer");
    }

    /// WHIR `LastRound`: the final sumcheck claim refuses. Legacy returns
    /// `Pcs(Verify("sumcheck final"))`; the split matches.
    #[test]
    fn split_refuses_whir_last_round_like_legacy() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 4, 4, 0xAB_03);
        let p = whir_prover(&f);
        let votes = [3u64, 1, 0, 2, 3, 3, 0, 1];
        let (_, pkg, w) = f.ballot(0, &votes, 7, &mut StdRng::seed_from_u64(4));
        let bytes = whir::with_tamper(whir::Tamper::LastRound, || {
            p.prove(&pkg, &w, 7).expect("prove")
        });
        let legacy = p.verify(&pkg, 7, &bytes).expect_err("legacy refuses");
        assert!(matches!(
            legacy,
            VerifyError::Pcs(crate::pcs::PcsError::Verify("sumcheck final"))
        ));
        split_tamper_check(&p, &pkg, 7, &bytes);
        let _rec = p
            .verify_record(&pkg, 7, &bytes)
            .expect("verify_record accepts LastRound");
    }
}
