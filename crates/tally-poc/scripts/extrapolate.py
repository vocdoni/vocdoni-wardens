#!/usr/bin/env python3
"""Per-warden totals for N counted ballots from tally-bench ROW lines (README §Extrapolation).

Each chunk size c measured with 1 and 32 threads gives, for m = ceil(N / c) chunks:
CPU = m * cpu_1t; wall on 32 threads = the better of m chunks in a row at 32 threads each, or
batches of k one-thread chunks side by side (k = min(32, mem budget / RSS_1t));
proof = m * bytes; verify = m * verify_1t.
Run: python3 -I crates/tally-poc/scripts/extrapolate.py target/bench/results.txt [mem_gb]
"""
import math
import sys

path = sys.argv[1]
budget = float(sys.argv[2]) if len(sys.argv) > 2 else 32.0
runs = {}
for line in open(path):
    if not line.startswith("ROW|"):
        continue
    f = line.strip().split("|")[1:]
    prof, n, lanes, threads = f[0], int(f[1]), int(f[2]), int(f[3])
    runs[(prof, lanes, n, threads)] = {
        "wall": float(f[4]), "cpu": float(f[5]), "verify": float(f[6]),
        "bytes": int(f[8]), "rss": float(f[9]), "bits": float(f[12]),
    }

for prof in sorted({k[0] for k in runs}):
    sizes = sorted({k[2] for k in runs if k[0] == prof and k[1] == 2})
    print(f"\n{prof}, L = 2")
    print("| N | c | chunks | CPU | wall, 32 threads | proof | verify | conj. bits |")
    print("|---|---|---|---|---|---|---|---|")
    # 173,400 is the policy's tally capacity (ballot::params::MAX_TALLY_CENSUS).
    for N in (10_000, 100_000, 173_400):
        for c in sizes:
            one, par = runs.get((prof, 2, c, 1)), runs.get((prof, 2, c, 32))
            if not one or not par:
                continue
            m = math.ceil(N / c)
            k = max(1, min(32, int(budget // max(one["rss"], 0.01))))
            wall = min(m * par["wall"], math.ceil(m / k) * one["wall"])
            print(
                f"| {N:,} | {c} | {m} | {m * one['cpu'] / 3600:.2f} h | {wall / 60:.1f} min "
                f"| {m * one['bytes'] / 1e9:.2f} GB | {m * one['verify']:.0f} s | {one['bits']:.1f} |"
            )
