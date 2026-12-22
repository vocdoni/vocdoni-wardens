//! `Prover<P>::verify` (STATEMENT.md "API"). Rebuilds the transcript in the exact order
//! the prover followed (STATEMENT.md "Transcript"), verifies the five zero-checks, then
//! binds the linear claims either through the Aurora identity at `ζ` (FRI) or through the
//! collapse sumcheck at `r` (STATEMENT.md "Checks" §U-LIN, §U-LIN-ML) and the backend's
//! opening. The verifier never builds a size-`N` table: ZC-G's activity indicator is the
//! closed-form prefix MLE.

use p3_field::{Field, PrimeCharacteristicRing};
use wardens_ballot::public::public_values;
use wardens_protocol::package::Package;

use crate::ballot::{
    BALLOT_ZC_DEGREE, ZC_G_DEGREE, ZC_T_S, ZcFShape, zc_f_act, zc_f_closure, zc_p_act,
    zc_p_closure, zc_s_act, zc_s_closure,
};
use crate::claims::{
    ZcRecord, build_claims, build_h_claims, mask_k_offsets, widths_for, zc_f_column_blocks,
    zc_p_column_blocks, zc_s_column_blocks, zc_t_column_blocks,
};
use crate::field::K;
use crate::linear::{c_over_n, g_degree_identity, ulin_identity};
use crate::linmap::{log_y, m_tilde_at_closed_form, y_tilde_at};
use crate::lookup::{TABLE_LEN, table as lookup_table};
use crate::mle::{eq_closed_form, evaluate_k_at_k, prefix_mle_at};
use crate::pcs::merkle::eval_round;
use crate::pcs::{Pcs, Point};
use crate::prover::{Prover, VerifyError, k_unit};
use crate::sumcheck::{self, SumcheckTrace};
use crate::transcript::Transcript;
use crate::wire::Binding;
use crate::zerocheck::gamma_powers;

/// What a verification exposed, for the aggregate proof (`crates/ballots-aggr-proof`):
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
        let u = k_unit();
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
            move |cols: &[K]| {
                if zc_g_active {
                    let h = cols.first().copied().unwrap_or(K::ZERO)
                        + u * cols.get(1).copied().unwrap_or(K::ZERO);
                    let w_e = cols.get(2).copied().unwrap_or(K::ZERO);
                    let w_o = cols.get(3).copied().unwrap_or(K::ZERO);
                    vec![h * (alpha - w_e) * (alpha - w_o) - K::ONE]
                } else {
                    vec![K::ZERO]
                }
            },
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
    columns: Vec<crate::layout::Block>,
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
    layout: &crate::layout::Layout,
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
    // act_T is the first 256 of 512 (STATEMENT.md "Checks" §ZC-T).
    let act_f = {
        let mut v = vec![K::ZERO; 512];
        for cell in v.iter_mut().take(TABLE_LEN) {
            *cell = K::ONE;
        }
        v
    };
    let eq_s = eq_closed_form(&tau, &sigma);
    let act_at_sigma = evaluate_k_at_k(&act_f, &sigma);
    // Public T̃(σ_T) over 512 entries: table[0..256] + table[0..256] repeated so the second
    // half is non-live. The MLE is the table repeated; verifier builds it O(512) locally.
    let mut t_tab: Vec<K> = Vec::with_capacity(512);
    let table = lookup_table();
    for i in 0..512 {
        t_tab.push(table.get(i % TABLE_LEN).copied().unwrap_or(K::ZERO));
    }
    let t_eval = evaluate_k_at_k(&t_tab, &sigma);
    if final_evals.get(3).copied().unwrap_or(K::ZERO) != t_eval {
        return Err(VerifyError::ZeroCheck("ZC-T T col"));
    }
    let cs: Vec<K> = if active {
        let ht = final_evals.first().copied().unwrap_or(K::ZERO)
            + k_unit() * final_evals.get(1).copied().unwrap_or(K::ZERO);
        let mu = final_evals.get(2).copied().unwrap_or(K::ZERO);
        vec![ht * (alpha - t_eval) - mu]
    } else {
        vec![K::ZERO]
    };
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
    layout: &crate::layout::Layout,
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
    let u = k_unit();
    let constraint = |c: &[K]| -> Vec<K> {
        if !active {
            return vec![K::ZERO];
        }
        let h = c.first().copied().unwrap_or(K::ZERO) + u * c.get(1).copied().unwrap_or(K::ZERO);
        let w_e = c.get(2).copied().unwrap_or(K::ZERO);
        let w_o = c.get(3).copied().unwrap_or(K::ZERO);
        vec![h * (alpha.double() - w_e - w_o)]
    };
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

fn zc_f_act_lifted(layout: &crate::layout::Layout) -> Act {
    Act::Table(zc_f_act(layout).into_iter().map(K::from).collect())
}

fn zc_p_act_lifted(layout: &crate::layout::Layout) -> Option<Act> {
    zc_p_act(layout).map(|v| Act::Table(v.into_iter().map(K::from).collect()))
}

fn zc_s_act_lifted(layout: &crate::layout::Layout) -> Act {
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
}
