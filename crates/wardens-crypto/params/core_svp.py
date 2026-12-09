import argparse
import hashlib
import json
import math
import platform
from pathlib import Path


Q = 2**64 - 2**32 + 1
N = 10**7
STDDEV = 16.0
BOUND = 511
CLASSICAL_SLOPE = 0.292
QUANTUM_SLOPE = 0.265
PROFILES = [("small", 256, 5, 17), ("balanced", 512, 3, 10), ("conservative", 1024, 2, 7)]


def log_delta(beta):
    return (math.log(beta / (2 * math.pi * math.e)) + math.log(math.pi * beta) / beta) / (2 * (beta - 1))


def integer_candidates(optimum, lower, upper):
    return {lower, upper, max(lower, min(upper, math.floor(optimum))), max(lower, min(upper, math.ceil(optimum)))}


def cost(beta, dimension, **extra):
    return dict(block=beta, lattice_dimension=dimension, classical_bits=CLASSICAL_SLOPE * beta,
                quantum_bits=QUANTUM_SLOPE * beta, **extra)


def primal(n, samples, sigma):
    for beta in range(40, n + samples + 2):
        lo, hi = max(n + 2, beta), n + samples + 1
        ld = log_delta(beta)
        ds = integer_candidates(math.sqrt((n + 1) * math.log(Q) / ld), lo, hi)
        margin = lambda dim: (2 * beta - dim - 1) * ld + (dim - n - 1) / dim * math.log(Q) - math.log(sigma) - 0.5 * math.log(beta)
        dim = max(ds, key=margin)
        if margin(dim) >= 0:
            return cost(beta, dim, selected_samples=dim - n - 1, sigma=sigma)
    return None


def dual(n, samples, sigma):
    for beta in range(40, n + samples + 1):
        lo, hi = max(n + 1, beta), n + samples
        ld = log_delta(beta)
        ds = integer_candidates(math.sqrt(n * math.log(Q) / ld), lo, hi)
        length = lambda dim: (dim - 1) * ld + n * math.log(Q) / dim
        dim = min(ds, key=length)
        if math.log(sigma) + length(dim) - math.log(Q) <= math.log(0.1):
            return cost(beta, dim, sigma=sigma, distinguishing_threshold=0.1)
    return None


def sis(rows, columns, target):
    for beta in range(40, columns + 1):
        lo, hi = max(rows + 1, beta), columns
        ld = log_delta(beta)
        ds = integer_candidates(math.sqrt(rows * math.log(Q) / ld), lo, hi)
        length = lambda dim: (dim - 1) * ld + rows * math.log(Q) / dim
        dim = min(ds, key=length)
        if length(dim) <= math.log(target):
            return cost(beta, dim, target_l2=target, target_log2=math.log2(target))
    return None


def profile(name, d, rows, rank):
    coefficients = d * rank
    lwe_n, lwe_m = (rank - rows - 1) * d, (rows + 1) * d
    aggregate_coeff_bound = N * BOUND
    collision_l2 = 2 * aggregate_coeff_bound * math.sqrt(coefficients)
    commitment = 8 * (rows + 1) * d
    levels = d.bit_length() - 1
    ntt_twiddles = (rank + rows) * (d // 2) * levels
    ntt_pointwise = rows * rank * d
    ntt_twist = rank * d
    ntt_untwist_scale = rows * d
    packed_bits = (2 * aggregate_coeff_bound + 1).bit_length()
    return dict(
        name=name, d=d, msis_rows=rows, randomness_rank=rank,
        randomness_coefficients=coefficients, lwe_secret_dimension=lwe_n, lwe_samples=lwe_m,
        coefficient_distribution="discrete Gaussian exp(-x^2/(2*16^2)), conditioned on |x|<=511",
        coefficient_bound=BOUND, individual_l2_bound=BOUND * math.sqrt(coefficients),
        aggregate_coefficient_bound=aggregate_coeff_bound,
        aggregate_l2_bound=aggregate_coeff_bound * math.sqrt(coefficients),
        collision_l2_bound=collision_l2, collision_coefficient_bound=2 * aggregate_coeff_bound,
        isolated_primal=primal(lwe_n, lwe_m, STDDEV),
        isolated_dual_diagnostic=dual(lwe_n, lwe_m, STDDEV),
        hinted_primal_sensitivity=primal(lwe_n, lwe_m, STDDEV / 2),
        hinted_dual_sensitivity=dual(lwe_n, lwe_m, STDDEV / 2),
        aggregate_sis=sis(rows * d, coefficients, collision_l2),
        hybrid="NOT IMPLEMENTED; no full hiding security claim",
        commitment_bytes_full_message_polynomial=commitment,
        commitment_bytes_projected_t1_by_lanes={str(lanes): 8 * (rows * d + lanes) for lanes in range(1, 7)},
        package_delta_bytes_projected_t1=8 * rows * d - 32,
        per_warden_payload_bytes_projected_t1_L6=1088 + 8 * (rows * d + 6),
        t0_bytes=8 * rows * d, t1_bytes=8 * d,
        package_delta_bytes_by_lanes={str(lanes): commitment - (32 + 8 * lanes) for lanes in range(1, 7)},
        per_warden_payload_bytes_including_kem=1088 + commitment,
        aggregate_randomness_bytes_field_encoding=8 * coefficients,
        aggregate_opening_bytes_L6=8 * coefficients + 48,
        aggregate_randomness_bytes_bitpacked=(coefficients * packed_bits + 7) // 8,
        aggregate_coefficient_encoding_bits=packed_bits,
        matrix_bytes_stacked=8 * (rows + 1) * rank * d,
        B0_multiplications_naive=rows * rank * d * d,
        B0_multiplications_ntt_cached_matrix=ntt_twiddles + ntt_pointwise + ntt_twist + ntt_untwist_scale,
        ntt_breakdown=dict(twiddles=ntt_twiddles, pointwise=ntt_pointwise,
                           forward_twist=ntt_twist, inverse_untwist_and_scale=ntt_untwist_scale),
        ntt_model="dense radix-2 cyclic transforms plus twists; count unit twiddles; cached matrix NTT; inverse scale folded into untwist",
        gaussian_tail_union_log2_upper=-((BOUND + 1)**2) / (2 * STDDEV**2 * math.log(2))
            + math.log2(2 * coefficients * N * 16),
        smoothing_requirement_stddev=math.sqrt(math.log(2 * coefficients * (1 + 2**192))) / math.pi,
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--scan", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        for rows, columns, beta in [(256, 1024, 439), (768, 2048, 500), (1280, 4352, 600)]:
            ld = log_delta(beta)
            lo, hi = max(rows + 1, beta), columns
            f = lambda dim: (dim - 1) * ld + rows * math.log(Q) / dim
            ds = integer_candidates(math.sqrt(rows * math.log(Q) / ld), lo, hi)
            assert abs(min(f(dim) for dim in ds) - min(f(dim) for dim in range(lo, hi + 1))) < 1e-10
        for n, samples, beta in [(1024, 768, 439), (2816, 1536, 500), (3072, 2048, 600)]:
            lo, hi = max(n + 2, beta), n + samples + 1
            ld = log_delta(beta)
            f = lambda dim: (2 * beta - dim - 1) * ld + (dim - n - 1) / dim * math.log(Q)
            ds = integer_candidates(math.sqrt((n + 1) * math.log(Q) / ld), lo, hi)
            assert abs(max(f(dim) for dim in ds) - max(f(dim) for dim in range(lo, hi + 1))) < 1e-10
        assert all(Q % (2 * d) == 1 for _, d, _, _ in PROFILES)
        ternary_pairs = [(a, b) for a in range(-1, 2) for b in range(-1, 2)]
        assert sum(abs(a + b) == 2 for a, b in ternary_pairs) == 2
        for _, d, rows, rank in PROFILES:
            assert 2 * N * BOUND * math.sqrt(d * rank) < Q
        print("PASS: optimizer cross-checks, Goldilocks NTT divisibility, ternary hint leakage, nonvacuous SIS targets")
        return
    result = dict(
        engine="standalone-core-svp-gsa-diagnostic-v1; NOT lattice-estimator",
        python=platform.python_version(),
        script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        q=Q, N=N, classical_slope=CLASSICAL_SLOPE, quantum_slope=QUANTUM_SLOPE,
        formulas={
            "delta": "(beta/(2*pi*e) * (pi*beta)^(1/beta))^(1/(2*(beta-1)))",
            "primal": "sigma*sqrt(beta) <= delta^(2*beta-D-1) * q^((D-n-1)/D), n+2<=D<=n+m+1, D>=beta",
            "dual_diagnostic": "sigma*delta^(D-1)*q^(n/D)/q <= 0.1, n+1<=D<=n+m, D>=beta",
            "sis": "delta^(D-1)*q^(h/D) <= 2*N*B*sqrt(M), h+1<=D<=M, D>=beta",
            "tail": "Pr[|X|>=B+1] <= 2*exp(-(B+1)^2/(2*sigma^2)); union bound over 16*N*M coefficients",
            "smoothing": "effective_stddev >= sqrt(ln(2*M*(1+1/epsilon)))/pi, epsilon=2^-192, rho_s convention",
        },
        assumptions=[
            "Full random stacked matrix; estimate the stronger view transmitting the full message polynomial",
            "Optional projection transmits only L low coefficients of t1; hiding follows by discarding public information; binding still uses B0",
            "Independent ideal Gaussian samples before truncation, replaced by a secure 256-bit seed expander",
            "Hinted sigma/2 is a sensitivity scenario only; primary Hint-MLWE theorem was unavailable",
            "GSA and coefficient-lattice heuristic; no module-specific, hybrid, or optimized dual attacks",
            "Dense operation counts, not measured native or AIR cost",
        ],
        profiles=[profile(*p) for p in PROFILES],
    )
    if args.scan:
        result["scan"] = [profile(f"d{d}-k{k}-r{r}", d, k, r)
                          for d, ks in [(256, range(3, 7)), (512, range(2, 5)), (1024, range(1, 4))]
                          for k in ks for t in range(math.ceil(2048 / d), math.ceil(4096 / d) + 1)
                          for r in [k + 1 + t]]
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
