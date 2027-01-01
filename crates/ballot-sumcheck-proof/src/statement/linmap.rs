//! Linear-map pieces of U-LIN (STATEMENT.md "Checks"). Prover tabulates
//! `T[x] = M̃(ρ, x)` for `x ∈ {0,1}^{ℓ_w}`; verifier evaluates `ỹ(ρ)` and `M̃(ρ, u)` at an
//! arbitrary `u ∈ K^{ℓ_w}` from the public values. `A`, `b` are read from
//! `wardens_crypto::lattice::Matrix`; the per-ballot weight enters the `V` columns as a public
//! scalar passed in from `prover.rs` and `verifier.rs`.

use std::sync::Arc;

use p3_field::{Field, PrimeCharacteristicRing};
use wardens_ballot::params::StarkElectionParams;
use wardens_ballot::public::{PV_T0, pv_t1};
use wardens_crypto::lattice::{D, PSI, RANK, ROWS, intt};

use crate::field::{F, K, fp_to_f};
use crate::mle::eq_table;
#[cfg(test)]
use crate::mle::evaluate_k_at_k;
use crate::statement::layout::Layout;

/// `ψ^(2·bitrev8(e)+1)`, the point slot `e` of the NTT holds.
fn omega(e: usize) -> F {
    let bitrev = (e as u8).reverse_bits() as u32;
    let exp = (2u64 * u64::from(bitrev) + 1) & 511;
    fp_to_f(PSI).exp_u64(exp)
}

/// `out[t] = Σ_e c[e]·ω_e^t`, the transposed negacyclic NTT: one size-256 DFT with root `ψ²`
/// on `c` in bit-reversed order (`ω_e^t = ψ^t·(ψ²)^{bitrev8(e)·t}`), then a twist by `ψ^t`.
fn transposed_ntt(c: &[K]) -> Vec<K> {
    let mut a: Vec<K> = c.to_vec();
    a.resize(D, K::ZERO);
    let omega = fp_to_f(PSI).square();
    let mut len = 2usize;
    while len <= D {
        let step = omega.exp_u64((D / len) as u64);
        for chunk in a.chunks_mut(len) {
            let (lo, hi) = chunk.split_at_mut(len / 2);
            let mut tw = F::ONE;
            for (x, y) in lo.iter_mut().zip(hi.iter_mut()) {
                let t = *y * K::from(tw);
                *y = *x - t;
                *x += t;
                tw *= step;
            }
        }
        len <<= 1;
    }
    let psi = fp_to_f(PSI);
    let mut twist = F::ONE;
    for v in a.iter_mut() {
        *v *= K::from(twist);
        twist *= psi;
    }
    a
}

/// `b` in coefficient form from `b̂` through `intt`; shared across `ν`.
fn b_coeffs(matrix: &wardens_crypto::lattice::Matrix) -> Vec<[F; D]> {
    let mut out = Vec::with_capacity(matrix.b_hat().len());
    for bhat in matrix.b_hat() {
        let mut p = *bhat;
        intt(&mut p);
        let mut c = [F::ZERO; D];
        for (ci, pi) in c.iter_mut().zip(p.iter()) {
            *ci = fp_to_f(*pi);
        }
        out.push(c);
    }
    out
}

/// `(sign, index)` of `b_j[(l−t) mod 256]` with `X^256 = −1` sign.
fn b_index(l: usize, t: usize) -> (bool, usize) {
    if t <= l {
        (true, l - t)
    } else {
        (false, D - (t - l))
    }
}

/// `out[l·D + e] = ω_e^{-l}` for `l ∈ 0..lanes`, `e ∈ 0..D`. Uses `ω_e^{-1} = ω_{255−e}`:
/// slot order is bit-reversed, so complementing the reversed index negates the odd exponent
/// mod 512. `D·lanes` base-field mults walk the power; the verifier reuses it across `j`.
fn omega_inv_powers(lanes: usize) -> Vec<F> {
    let mut row = vec![F::ONE; D];
    let mut inv = vec![F::ZERO; D];
    for (e, slot) in inv.iter_mut().enumerate() {
        *slot = omega(D - 1 - e);
    }
    let mut out = vec![F::ONE; lanes * D];
    for l in 0..lanes {
        for (e, &r) in row.iter().enumerate() {
            if let Some(cell) = out.get_mut(l * D + e) {
                *cell = r;
            }
        }
        for (r, &iv) in row.iter_mut().zip(inv.iter()) {
            *r *= iv;
        }
    }
    out
}

/// `ℓ_y = log2(next_pow2(ν·1280 + νL))`. The `y` index space.
pub fn log_y(layout: &Layout) -> usize {
    let n_out = layout
        .nu
        .saturating_mul(ROWS)
        .saturating_mul(D)
        .saturating_add(layout.nu.saturating_mul(layout.lanes))
        .next_power_of_two();
    n_out.trailing_zeros() as usize
}

/// Tabulate `T[x] = M̃(ρ, x)` over the full witness index space. `weight` is the per-ballot
/// weight (public, and scales the `V` columns when the policy is weighted).
pub fn tabulate_m_rho(
    params: &StarkElectionParams,
    matrix: &Arc<wardens_crypto::lattice::Matrix>,
    layout: &Layout,
    rho: &[K],
    weight: u64,
) -> Vec<K> {
    let nu = layout.nu;
    let n_fields = layout.n_fields;
    let lanes = layout.lanes;
    let big_n = layout.n;
    let mut t = vec![K::ZERO; big_n];

    let out_t0_len = nu.saturating_mul(ROWS).saturating_mul(D);
    let n_out = out_t0_len
        .saturating_add(nu.saturating_mul(lanes))
        .next_power_of_two();
    let log_y_v = n_out.trailing_zeros() as usize;
    if rho.len() != log_y_v {
        return t;
    }
    let eq_rho_out = eq_table(rho);

    // R block, index (i, j, t): T = Σ_{k,e} eq_out(i·1280 + k·256 + e)·Â_{k,j}[e]·ω_e^t
    // plus Σ_l eq_out(ν·1280 + i·L + l)·sgn(l,t)·b_j[(l−t) mod 256].
    let r_off = layout.r.offset;
    let a_hat_slice = matrix.a_hat();
    // Precompute `inner[i][j][e] = Σ_k eq_out(i·1280 + k·256 + e) · Â_{k,j}[e]`.
    let mut inner = vec![K::ZERO; nu * RANK * D];
    for i in 0..nu {
        let base_i = i * ROWS * D;
        for k in 0..ROWS {
            let row_start = k * RANK;
            let row_end = row_start + RANK;
            let row = a_hat_slice.get(row_start..row_end).unwrap_or(&[] as &[_]);
            for (j, a_poly) in row.iter().enumerate() {
                for (e, &aval) in a_poly.iter().enumerate() {
                    let eq_val = eq_rho_out
                        .get(base_i + k * D + e)
                        .copied()
                        .unwrap_or(K::ZERO);
                    if let Some(cell) = inner.get_mut((i * RANK + j) * D + e) {
                        *cell += eq_val * K::from(fp_to_f(aval));
                    }
                }
            }
        }
    }
    let b_c = b_coeffs(matrix);
    for i in 0..nu {
        let base_t1 = out_t0_len + i * lanes;
        for j in 0..RANK {
            let bj = b_c.get(j).copied().unwrap_or([F::ZERO; D]);
            // t̂0 part for every t at once: Σ_e inner[e]·ω_e^t is the transposed NTT.
            let start = (i * RANK + j) * D;
            let t0_part = transposed_ntt(inner.get(start..start + D).unwrap_or(&[]));
            for t_idx in 0..D {
                let addr = r_off + (i * RANK + j) * D + t_idx;
                if addr >= big_n {
                    break;
                }
                let mut acc = t0_part.get(t_idx).copied().unwrap_or(K::ZERO);
                for l in 0..lanes {
                    let (sgn, idx) = b_index(l, t_idx);
                    let bval = bj.get(idx).copied().unwrap_or(F::ZERO);
                    let eq_l = eq_rho_out.get(base_t1 + l).copied().unwrap_or(K::ZERO);
                    let term = eq_l * K::from(bval);
                    acc += if sgn { term } else { -term };
                }
                if let Some(cell) = t.get_mut(addr) {
                    *cell = acc;
                }
            }
        }
    }

    // ----- A block: a_{l,k} for l < L, 1 ≤ k < θ. M[(i,l), a_{l,k}] = (i+1)^k. -----
    let a_off = layout.a.offset;
    let theta = layout.theta;
    for l in 0..lanes {
        for k in 1..theta {
            let addr = a_off + l * (theta - 1) + (k - 1);
            if addr >= big_n {
                break;
            }
            let mut acc = K::ZERO;
            for i in 0..nu {
                let base_t1 = out_t0_len + i * lanes;
                let eq_l = eq_rho_out.get(base_t1 + l).copied().unwrap_or(K::ZERO);
                let mut p = F::ONE;
                for _ in 0..k {
                    p *= F::from_u64((i + 1) as u64);
                }
                acc += eq_l * K::from(p);
            }
            if let Some(cell) = t.get_mut(addr) {
                *cell = acc;
            }
        }
    }

    // ----- V block: v_j → Σ_i eq_out(ν·1280 + i·L + lane) · wt · 2^(B · slot) -----
    //
    // Weighted mode scales by `weight`; otherwise by 1.
    let v_off = layout.v.offset;
    let packing = params.packing();
    let k_bits = usize::from(packing.bits);
    let per_lane = usize::from(packing.slots);
    let wt = if params.mode.weighted {
        F::from_u64(weight)
    } else {
        F::ONE
    };
    for j in 0..n_fields {
        let lane = j / per_lane;
        let slot = j % per_lane;
        let addr = v_off + j;
        if addr >= big_n {
            break;
        }
        let mut power = F::ONE;
        for _ in 0..(k_bits * slot) {
            power *= F::from_u64(2);
        }
        let coeff = power * wt;
        let mut acc = K::ZERO;
        for i in 0..nu {
            let base_t1 = out_t0_len + i * lanes;
            let eq_l = eq_rho_out.get(base_t1 + lane).copied().unwrap_or(K::ZERO);
            acc += eq_l * K::from(coeff);
        }
        if let Some(cell) = t.get_mut(addr) {
            *cell = acc;
        }
    }
    t
}

/// Table-based `M̃(ρ, u)`, the reference the closed form is tested against.
#[cfg(test)]
pub fn m_tilde_at(
    params: &StarkElectionParams,
    matrix: &Arc<wardens_crypto::lattice::Matrix>,
    layout: &Layout,
    rho: &[K],
    u: &[K],
    weight: u64,
) -> K {
    let t = tabulate_m_rho(params, matrix, layout, rho, weight);
    evaluate_k_at_k(&t, u)
}

/// `block_tail_eq(u, log_len, id)` = `Π_{β=log_len..log_n} ((1−u_β)(1−b_β) + u_β·b_β)` with
/// `b_β` the bit of `id`. Carries the "`u` selects this block" weight when the block sits at
/// offset `id · 2^log_len` in the layout.
fn block_tail_eq(u: &[K], log_len: usize, id: usize) -> K {
    let log_n = u.len();
    if log_len >= log_n {
        return K::ONE;
    }
    let mut p = K::ONE;
    for beta in log_len..log_n {
        let b = (id >> (beta - log_len)) & 1;
        let ub = u.get(beta).copied().unwrap_or(K::ZERO);
        p *= if b == 1 { ub } else { K::ONE - ub };
    }
    p
}

/// Closed-form `M̃(ρ, u)` (STATEMENT.md "Checks"): the R block through
/// `V(e, u_lo) = Π_β((1−u_β) + u_β·ω_e^{2^β})` and `eq(u_mid, i·18+j)`, A and V as closed
/// sums over their live entries, each block selected by `block_tail_eq`.
pub fn m_tilde_at_closed_form(
    params: &StarkElectionParams,
    matrix: &Arc<wardens_crypto::lattice::Matrix>,
    layout: &Layout,
    rho: &[K],
    u: &[K],
    weight: u64,
) -> K {
    let nu = layout.nu;
    let lanes = layout.lanes;
    let theta = layout.theta;
    let n_fields = layout.n_fields;
    let big_n = layout.n;
    let log_n = big_n.trailing_zeros() as usize;
    if u.len() != log_n {
        return K::ZERO;
    }
    let out_t0_len = nu.saturating_mul(ROWS).saturating_mul(D);
    let n_out = out_t0_len
        .saturating_add(nu.saturating_mul(lanes))
        .next_power_of_two();
    let log_y_v = n_out.trailing_zeros() as usize;
    if rho.len() != log_y_v {
        return K::ZERO;
    }
    // eq(ρ, addr) as a split product: the t1, A and V blocks read at most ν·lanes addresses
    // of the 2^{log_y} table, so two tables of 2^8 and 2^{log_y−8} entries replace it and the
    // t0 part shares them (`eq_out_lo[addr & 0xFF] · eq_out_hi[addr >> 8]`).
    let log_lo = 8usize.min(log_y_v);
    let rho_lo_out = rho.get(..log_lo).unwrap_or(&[]);
    let rho_hi_out = rho.get(log_lo..).unwrap_or(&[]);
    let eq_out_lo = eq_table(rho_lo_out);
    let eq_out_hi = eq_table(rho_hi_out);
    let eq_at_out = |addr: usize| -> K {
        let lo = addr & ((1usize << log_lo) - 1);
        let hi = addr >> log_lo;
        let el = eq_out_lo.get(lo).copied().unwrap_or(K::ZERO);
        let eh = eq_out_hi.get(hi).copied().unwrap_or(K::ZERO);
        el * eh
    };
    let mut acc = K::ZERO;

    // ----- R block: addr = (i*18+j)·256 + t, i<ν, j<18, t<256, a prefix of the cube -----
    let log_r = log_n;
    if log_r >= 8 && log_r <= log_n {
        let r_id = if log_r < usize::BITS as usize {
            layout.r.offset >> log_r
        } else {
            0
        };
        let tail_r = block_tail_eq(u, log_r, r_id);
        if tail_r != K::ZERO {
            let u_lo = u.get(0..8).unwrap_or(&[]);
            let u_mid = u.get(8..log_r).unwrap_or(&[]);
            let eq_mid = eq_table(u_mid);
            // V(e, u_lo) = Π_{β<8} ((1 − u_β) + u_β · ω_e^{2^β}): the negacyclic NTT at slot e
            // of the polynomial with coefficients eq_u_lo[t], read by both t0 and t1.
            let mut v_e = vec![K::ZERO; D];
            for (e, cell) in v_e.iter_mut().enumerate() {
                let we = omega(e);
                let mut prod = K::ONE;
                let mut we_pow = we;
                for ub in u_lo.iter().copied() {
                    prod *= (K::ONE - ub) + ub * K::from(we_pow);
                    we_pow = we_pow * we_pow;
                }
                *cell = prod;
            }

            // t0: eq_ρ_out splits over the R address (5i+k)·D+e as eq_hi[5i+k]·eq_lo[e], so the
            // warden sum folds into C[k,j] = Σ_i eq_hi[5i+k]·eq_mid[18i+j] and Â is read once
            // per call against W[e] = eq_lo[e]·V_e[e] (.tex "The lattice half as one linear map").
            // `eq_out_lo`/`eq_out_hi` (split at bit 8) are shared with the t1/A/V reads.
            let mut w = vec![K::ZERO; D];
            for (e, cell) in w.iter_mut().enumerate() {
                let el = eq_out_lo.get(e).copied().unwrap_or(K::ZERO);
                let ve = v_e.get(e).copied().unwrap_or(K::ZERO);
                *cell = el * ve;
            }
            let mut c = vec![K::ZERO; ROWS * RANK];
            for i in 0..nu {
                for k in 0..ROWS {
                    let eh = eq_out_hi.get(ROWS * i + k).copied().unwrap_or(K::ZERO);
                    if eh == K::ZERO {
                        continue;
                    }
                    for j in 0..RANK {
                        let em = eq_mid.get(i * RANK + j).copied().unwrap_or(K::ZERO);
                        if let Some(cell) = c.get_mut(k * RANK + j) {
                            *cell += eh * em;
                        }
                    }
                }
            }
            let a_hat_slice = matrix.a_hat();
            let mut t0_sum = K::ZERO;
            for k in 0..ROWS {
                for j in 0..RANK {
                    let c_kj = c.get(k * RANK + j).copied().unwrap_or(K::ZERO);
                    if c_kj == K::ZERO {
                        continue;
                    }
                    if let Some(a_poly) = a_hat_slice.get(k * RANK + j) {
                        let mut dot = K::ZERO;
                        for (e, &a_val) in a_poly.iter().enumerate() {
                            let we = w.get(e).copied().unwrap_or(K::ZERO);
                            dot += we * K::from(fp_to_f(a_val));
                        }
                        t0_sum += c_kj * dot;
                    }
                }
            }

            // t1: S_j[l] = d⁻¹·Σ_e b̂_j[e]·V_e[e]·ω_e^{-l}, the inverse NTT of the pointwise
            // product, is coefficient l of b_j·r_u with r_u = eq_u_lo. The t1 address has no eq
            // split, so the warden sum is formed directly in C'[j,l]; t1_sum = Σ_{j,l} S·C'.
            let inv_d = F::from_u64(D as u64).try_inverse().unwrap_or(F::ZERO);
            let omega_inv_pow = omega_inv_powers(lanes);
            let b_hat_slice = matrix.b_hat();
            let mut s = vec![K::ZERO; RANK * lanes];
            let mut p = vec![K::ZERO; D];
            for j in 0..RANK {
                let Some(bhat) = b_hat_slice.get(j) else {
                    continue;
                };
                for (e, cell) in p.iter_mut().enumerate() {
                    let be = fp_to_f(bhat.get(e).copied().unwrap_or(wardens_crypto::Fp::ZERO));
                    let ve = v_e.get(e).copied().unwrap_or(K::ZERO);
                    *cell = ve * K::from(be * inv_d);
                }
                for l in 0..lanes {
                    let mut acc_l = K::ZERO;
                    for (e, &pe) in p.iter().enumerate() {
                        let w_el = omega_inv_pow.get(l * D + e).copied().unwrap_or(F::ZERO);
                        acc_l += pe * K::from(w_el);
                    }
                    if let Some(cell) = s.get_mut(j * lanes + l) {
                        *cell = acc_l;
                    }
                }
            }
            let mut c_prime = vec![K::ZERO; RANK * lanes];
            for i in 0..nu {
                let base_i = out_t0_len + i * lanes;
                for j in 0..RANK {
                    let em = eq_mid.get(i * RANK + j).copied().unwrap_or(K::ZERO);
                    if em == K::ZERO {
                        continue;
                    }
                    for l in 0..lanes {
                        let eq_rho_l = eq_at_out(base_i + l);
                        if let Some(cell) = c_prime.get_mut(j * lanes + l) {
                            *cell += em * eq_rho_l;
                        }
                    }
                }
            }
            let mut t1_sum = K::ZERO;
            for j in 0..RANK {
                for l in 0..lanes {
                    let s_jl = s.get(j * lanes + l).copied().unwrap_or(K::ZERO);
                    let c_jl = c_prime.get(j * lanes + l).copied().unwrap_or(K::ZERO);
                    t1_sum += s_jl * c_jl;
                }
            }
            acc += tail_r * (t0_sum + t1_sum);
        }
    }

    // ----- A block: addr = a.offset + l·(θ−1) + (k−1), M[(i,l), a_{l,k}] = (i+1)^k -----
    {
        let log_a = layout.a.len.trailing_zeros() as usize;
        let a_id = if log_a < usize::BITS as usize {
            layout.a.offset >> log_a
        } else {
            0
        };
        let tail_a = block_tail_eq(u, log_a, a_id);
        if tail_a != K::ZERO {
            let u_within = u.get(0..log_a).unwrap_or(&[]);
            let eq_within = eq_table(u_within);
            let mut sum = K::ZERO;
            for l in 0..lanes {
                for k in 1..theta {
                    let addr = l * (theta - 1) + (k - 1);
                    let eq_a = eq_within.get(addr).copied().unwrap_or(K::ZERO);
                    if eq_a == K::ZERO {
                        continue;
                    }
                    let mut s_i = K::ZERO;
                    for i in 0..nu {
                        let eq_rho_l = eq_at_out(out_t0_len + i * lanes + l);
                        let mut p = F::ONE;
                        for _ in 0..k {
                            p *= F::from_u64((i + 1) as u64);
                        }
                        s_i += eq_rho_l * K::from(p);
                    }
                    sum += eq_a * s_i;
                }
            }
            acc += tail_a * sum;
        }
    }

    // ----- V block: addr = v.offset + j, j<n_fields, M coeff = weight·2^(B·(j mod per_lane)) -----
    {
        let log_v = layout.v.len.trailing_zeros() as usize;
        let v_id = if log_v < usize::BITS as usize {
            layout.v.offset >> log_v
        } else {
            0
        };
        let tail_v = block_tail_eq(u, log_v, v_id);
        if tail_v != K::ZERO {
            let u_within = u.get(0..log_v).unwrap_or(&[]);
            let eq_within = eq_table(u_within);
            let packing = params.packing();
            let k_bits = usize::from(packing.bits);
            let per_lane = usize::from(packing.slots);
            let wt = if params.mode.weighted {
                F::from_u64(weight)
            } else {
                F::ONE
            };
            let mut sum = K::ZERO;
            for j in 0..n_fields {
                let lane = j / per_lane;
                let slot = j % per_lane;
                let eq_v = eq_within.get(j).copied().unwrap_or(K::ZERO);
                if eq_v == K::ZERO {
                    continue;
                }
                let mut power = F::ONE;
                for _ in 0..(k_bits * slot) {
                    power *= F::from_u64(2);
                }
                let coeff = power * wt;
                let mut s_i = K::ZERO;
                for i in 0..nu {
                    let eq_rho_l = eq_at_out(out_t0_len + i * lanes + lane);
                    s_i += eq_rho_l;
                }
                sum += eq_v * s_i * K::from(coeff);
            }
            acc += tail_v * sum;
        }
    }
    acc
}

/// `ỹ(ρ) = Σ_out eq(ρ, out)·y[out]` over the `y` index space, as a split product: `y` is zero
/// outside the t0 prefix `[0, ν·ROWS·D)` and the t1 block at `out_t0_len`, so
/// `eq(ρ, addr) = eq_lo[addr & 0xFF]·eq_hi[addr >> 8]` gives every needed entry without a
/// 2^{log_y}-long vector.
pub fn y_tilde_at(params: &StarkElectionParams, public_values: &[u64], rho: &[K]) -> K {
    let nu = usize::from(params.wardens.nu);
    let lanes = usize::from(params.packing().lanes);
    let out_t0_len = nu.saturating_mul(ROWS).saturating_mul(D);
    let n_out = out_t0_len
        .saturating_add(nu.saturating_mul(lanes))
        .next_power_of_two();
    let log_y_v = n_out.trailing_zeros() as usize;
    if rho.len() != log_y_v {
        return K::ZERO;
    }
    let log_lo = 8usize.min(log_y_v);
    let rho_lo = rho.get(..log_lo).unwrap_or(&[]);
    let rho_hi = rho.get(log_lo..).unwrap_or(&[]);
    let eq_lo = eq_table(rho_lo);
    let eq_hi = eq_table(rho_hi);
    let mask_lo = (1usize << log_lo).saturating_sub(1);
    let mut acc = K::ZERO;
    // t0 block: address (i·ROWS+k)·D + e = hi·256 + e. `hi = i·ROWS + k` is an upper-bit
    // index; `e` is the low 8 bits. eq(ρ, addr) = eq_lo[e]·eq_hi[hi].
    for i in 0..nu {
        for k in 0..ROWS {
            let hi = i * ROWS + k;
            let eh = eq_hi.get(hi).copied().unwrap_or(K::ZERO);
            if eh == K::ZERO {
                continue;
            }
            let mut row = K::ZERO;
            for e in 0..D {
                let pv = public_values
                    .get(PV_T0 + i * (ROWS * D) + k * D + e)
                    .copied()
                    .unwrap_or(0);
                let el = eq_lo.get(e).copied().unwrap_or(K::ZERO);
                row += el * K::from(F::from_u64(pv));
            }
            acc += eh * row;
        }
    }
    // t1 block: address out_t0_len + i·lanes + l; not D-aligned in general.
    for i in 0..nu {
        for l in 0..lanes {
            let addr = out_t0_len + i * lanes + l;
            let el = eq_lo.get(addr & mask_lo).copied().unwrap_or(K::ZERO);
            let eh = eq_hi.get(addr >> log_lo).copied().unwrap_or(K::ZERO);
            let pv = public_values
                .get(pv_t1(nu) + i * lanes + l)
                .copied()
                .unwrap_or(0);
            acc += el * eh * K::from(F::from_u64(pv));
        }
    }
    acc
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField64;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use wardens_ballot::mode::BallotMode;
    use wardens_ballot::public::public_values;
    use wardens_ballot::testing::fixture_with_census;
    use wardens_crypto::lattice::Matrix;

    use super::*;
    use crate::config::B16;
    use crate::statement::layout::Layout;
    use crate::witness::check_witness;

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

    fn rand_k(rng: &mut StdRng) -> K {
        use rand::RngExt;
        let a = F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001);
        let b = F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001);
        crate::field::base_to_k(a, b)
    }

    fn fill_honest(
        w: &wardens_protocol::package::PackageWitness,
        votes: &[u64],
        layout: &Layout,
    ) -> Vec<F> {
        let mut out = vec![F::ZERO; layout.n];
        let r_off = layout.r.offset;
        for (i, ri) in w.r.iter().enumerate() {
            for (j, poly) in ri.as_chunks::<D>().0.iter().enumerate() {
                for (t_idx, &c) in poly.iter().enumerate() {
                    let addr = r_off + (i * RANK + j) * D + t_idx;
                    if let Some(cell) = out.get_mut(addr) {
                        *cell = crate::field::i8_to_f(c);
                    }
                }
            }
        }
        // A block: a_{l,k} = w.coeffs[l][k] for k = 1..θ-1.
        for l in 0..layout.lanes {
            for k in 1..layout.theta {
                let addr = layout.a.offset + l * (layout.theta - 1) + (k - 1);
                let fp = w.coeffs.get(l).and_then(|c| c.get(k)).copied();
                if let (Some(c), Some(cell)) = (fp, out.get_mut(addr)) {
                    *cell = fp_to_f(c);
                }
            }
        }
        // V: v_j = votes[j].
        for (j, v) in votes.iter().enumerate() {
            let addr = layout.v.offset + j;
            if let Some(cell) = out.get_mut(addr) {
                *cell = F::from_u64(*v);
            }
        }
        out
    }

    #[test]
    fn transposed_ntt_matches_the_direct_sum() {
        let mut rng = StdRng::seed_from_u64(7);
        let c: Vec<K> = (0..D)
            .map(|_| {
                use rand::RngExt;
                crate::field::base_to_k(
                    F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001),
                    F::from_u64(rng.random::<u64>() % 0xFFFF_FFFF_0000_0001),
                )
            })
            .collect();
        let fast = transposed_ntt(&c);
        for (t, got) in fast.iter().enumerate() {
            let mut acc = K::ZERO;
            for (e, ce) in c.iter().enumerate() {
                acc += *ce * K::from(omega(e).exp_u64(t as u64));
            }
            assert_eq!(*got, acc, "t = {t}");
        }
    }

    #[test]
    fn omega_matches_the_ntt_slot_point() {
        assert_eq!(omega(0), fp_to_f(PSI));
        for e in [0usize, 1, 15, 128, 255] {
            assert_eq!(omega(e).exp_u64(512), F::ONE);
        }
    }

    #[test]
    fn omega_complement_is_the_inverse_slot_point() {
        // Pins the identity `omega_inv_powers` relies on to avoid a field inverse per slot.
        for e in 0..D {
            assert_eq!(omega(e) * omega(D - 1 - e), F::ONE, "e={e}");
        }
    }

    #[test]
    fn tabulate_dot_witness_equals_y_tilde_rho_on_bench() {
        // Σ_x T[x]·w[x] = ỹ(ρ) for the honest bench witness.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let (_, pkg, w) = f.ballot(
            0,
            &[3, 1, 0, 2, 3, 3, 0, 1],
            7,
            &mut StdRng::seed_from_u64(1),
        );
        let matrix = Arc::new(Matrix::for_election(&f.policy.wardens.election_id).unwrap());
        let votes = check_witness(&f.policy, &matrix, &pkg, &w, 7).unwrap();
        let layout = Layout::new(&f.policy, B16).unwrap();
        let pv = public_values(&f.policy, &pkg, 7).unwrap();
        let mut rng = StdRng::seed_from_u64(0xABCD);
        let rho: Vec<K> = (0..log_y(&layout)).map(|_| rand_k(&mut rng)).collect();
        let t = tabulate_m_rho(&f.policy, &matrix, &layout, &rho, 7);
        let w_full = fill_honest(&w, &votes, &layout);
        let mut dot = K::ZERO;
        for (i, c) in w_full.iter().enumerate() {
            let ti = t.get(i).copied().unwrap_or(K::ZERO);
            dot += ti * K::from(*c);
        }
        let y_tilde = y_tilde_at(&f.policy, &pv, &rho);
        assert_eq!(dot, y_tilde);
    }

    #[test]
    fn m_tilde_at_matches_the_table() {
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let matrix = Arc::new(Matrix::for_election(&f.policy.wardens.election_id).unwrap());
        let layout = Layout::new(&f.policy, B16).unwrap();
        let mut rng = StdRng::seed_from_u64(0x1234);
        let rho: Vec<K> = (0..log_y(&layout)).map(|_| rand_k(&mut rng)).collect();
        let log_n = layout.n.trailing_zeros() as usize;
        let u: Vec<K> = (0..log_n).map(|_| rand_k(&mut rng)).collect();
        let t = tabulate_m_rho(&f.policy, &matrix, &layout, &rho, 1);
        let via_table = evaluate_k_at_k(&t, &u);
        let via_closed = m_tilde_at(&f.policy, &matrix, &layout, &rho, &u, 1);
        assert_eq!(via_table, via_closed);
    }

    #[test]
    fn m_tilde_closed_form_matches_the_table() {
        // At random ρ, u, the closed-form evaluator agrees with the table on every
        // (ν, θ) ∈ {(3, 2), (5, 3), (16, 9)}, both profiles and weight ∈ {1, random} over
        // bench_mode (weighted), so a regrouping error cannot hide at one shape.
        use rand::RngExt;
        for &(nu, theta) in &[(3u8, 2u8), (5, 3), (16, 9)] {
            let f = fixture_with_census(nu, theta, bench_mode(), 10, 6, 6, 1);
            let matrix = Arc::new(Matrix::for_election(&f.policy.wardens.election_id).unwrap());
            let mut rng = StdRng::seed_from_u64(0xC105ED ^ (u64::from(nu) * 31 + u64::from(theta)));
            for profile in [B16, crate::config::B4] {
                let layout = Layout::new(&f.policy, profile).unwrap();
                let log_n = layout.n.trailing_zeros() as usize;
                let weights = [1u64, 2 + (rng.random::<u64>() % 8)];
                for weight in weights {
                    let rho: Vec<K> = (0..log_y(&layout)).map(|_| rand_k(&mut rng)).collect();
                    let u: Vec<K> = (0..log_n).map(|_| rand_k(&mut rng)).collect();
                    let via_table = m_tilde_at(&f.policy, &matrix, &layout, &rho, &u, weight);
                    let via_closed =
                        m_tilde_at_closed_form(&f.policy, &matrix, &layout, &rho, &u, weight);
                    assert_eq!(
                        via_closed, via_table,
                        "nu={nu} theta={theta} profile={} weight={weight}",
                        profile.name
                    );
                }
            }
        }
    }

    #[test]
    fn y_tilde_is_linear_in_public_values() {
        // ỹ(ρ) is a linear form in the public values; it must distribute over F addition.
        let f = fixture_with_census(5, 3, bench_mode(), 10, 6, 6, 1);
        let layout = Layout::new(&f.policy, B16).unwrap();
        let mut rng = StdRng::seed_from_u64(0xA7);
        let rho: Vec<K> = (0..log_y(&layout)).map(|_| rand_k(&mut rng)).collect();
        let n_pv = wardens_ballot::public::num_public_values(5, 2);
        use rand::RngExt;
        let pv_a: Vec<u64> = (0..n_pv)
            .map(|_| rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
            .collect();
        let pv_b: Vec<u64> = (0..n_pv)
            .map(|_| rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
            .collect();
        let pv_sum: Vec<u64> = pv_a
            .iter()
            .zip(&pv_b)
            .map(|(a, b)| (F::from_u64(*a) + F::from_u64(*b)).as_canonical_u64())
            .collect();
        let ya = y_tilde_at(&f.policy, &pv_a, &rho);
        let yb = y_tilde_at(&f.policy, &pv_b, &rho);
        let ysum = y_tilde_at(&f.policy, &pv_sum, &rho);
        assert_eq!(ya + yb, ysum);
    }

    /// Oracle: build the full `y` vector of `2^{log_y}` base-field entries and compute
    /// `Σ_out eq(ρ, out)·y[out]` with the naive multilinear extension (`evaluate_f_at_k`).
    /// The split-product `y_tilde_at` must agree at every fixture shape and both profiles.
    #[test]
    fn y_tilde_split_form_matches_naive_oracle() {
        use crate::mle::evaluate_f_at_k;
        use rand::RngExt;
        for &(nu, theta) in &[(3u8, 2u8), (5, 3), (16, 9)] {
            let f = fixture_with_census(nu, theta, bench_mode(), 10, 6, 6, 1);
            let mut rng = StdRng::seed_from_u64(0xFADE ^ (u64::from(nu) * 7 + u64::from(theta)));
            for profile in [B16, crate::config::B4] {
                let nu_u = usize::from(f.policy.wardens.nu);
                let lanes = usize::from(f.policy.packing().lanes);
                let out_t0_len = nu_u * ROWS * D;
                let n_out = (out_t0_len + nu_u * lanes).next_power_of_two();
                let log_y_v = n_out.trailing_zeros() as usize;
                let n_pv = wardens_ballot::public::num_public_values(
                    nu_u,
                    usize::from(f.policy.packing().lanes),
                );
                let pv: Vec<u64> = (0..n_pv)
                    .map(|_| rng.random::<u64>() % 0xFFFF_FFFF_0000_0001)
                    .collect();
                let rho: Vec<K> = (0..log_y_v).map(|_| rand_k(&mut rng)).collect();

                // Naive: build the full y vector and evaluate its MLE.
                let mut y_full = vec![F::ZERO; n_out];
                for i in 0..nu_u {
                    for k in 0..ROWS {
                        for e in 0..D {
                            let addr = i * ROWS * D + k * D + e;
                            let v = pv
                                .get(PV_T0 + i * (ROWS * D) + k * D + e)
                                .copied()
                                .unwrap_or(0);
                            if let Some(c) = y_full.get_mut(addr) {
                                *c = F::from_u64(v);
                            }
                        }
                    }
                    for l in 0..lanes {
                        let addr = out_t0_len + i * lanes + l;
                        let v = pv.get(pv_t1(nu_u) + i * lanes + l).copied().unwrap_or(0);
                        if let Some(c) = y_full.get_mut(addr) {
                            *c = F::from_u64(v);
                        }
                    }
                }
                let naive = evaluate_f_at_k(&y_full, &rho);
                let split = y_tilde_at(&f.policy, &pv, &rho);
                assert_eq!(
                    split, naive,
                    "nu={nu} theta={theta} profile={}",
                    profile.name
                );
            }
        }
    }
}
