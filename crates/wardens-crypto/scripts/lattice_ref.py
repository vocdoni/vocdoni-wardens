#!/usr/bin/env python3
"""Independent reference of wardens-crypto's lattice module (src/lattice): ring, matrix, seed,
sampler, commitment and aggregate.

    python3 -I scripts/lattice_ref.py               prints src/lattice/kat_vectors.rs
    python3 -I scripts/lattice_ref.py --check FILE  exits 1 when FILE differs from that output

Integers mod p and hashlib.shake_256 only; self-checks run before any output. The CDT is read from
src/lattice/cdt.rs, which scripts/gen_cdt.py generates and checks; the sampler here is a binary search.
"""
import bisect
import hashlib
import os
import re
import sys

P = 2**64 - 2**32 + 1
D, ROWS, RANK, BLOCK = 256, 5, 18, 6
PROFILE_ID = 0x01
PSI = 0x1905_D02A_5C41_1F4E
DST_MATRIX_SEED = b"vocdoni-wardens v1 lattice-matrix-seed"
DST_MATRIX = b"vocdoni-wardens v1 lattice-matrix"
DST_R = b"vocdoni-wardens v1 lattice-r"
DST_KAT = b"vocdoni-wardens v1 lattice-kat"
KAT_ELECTION = bytes([0x11] * 32)
R_LEN = RANK * D
SHAKE_KIND_SEED = 0x06


def read_cdt():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "lattice", "cdt.rs")
    with open(path, encoding="utf-8") as f:
        rows = re.findall(r"\[0x([0-9a-f]{16}), 0x([0-9a-f]{16}), 0x([0-9a-f]{16})\]", f.read())
    cdt = [int(a, 16) | int(b, 16) << 64 | int(c, 16) << 128 for a, b, c in rows]
    assert len(cdt) == 254 and cdt == sorted(cdt)
    return cdt


CDT = read_cdt()


def shake(dst, data, n):
    return hashlib.shake_256(bytes([len(dst)]) + dst + data).digest(n)


def bitrev8(k):
    return int(f"{k:08b}"[::-1], 2)


ZETAS = [pow(PSI, bitrev8(k), P) for k in range(D)]
ZETAS_INV = [pow(z, P - 2, P) for z in ZETAS]
INV2 = pow(2, P - 2, P)


def ntt(a):
    a = list(a)
    for l in range(8):
        n = D >> (l + 1)
        for b in range(1 << l):
            z = ZETAS[(1 << l) + b]
            for j in range(2 * n * b, 2 * n * b + n):
                t = z * a[j + n] % P
                a[j + n] = (a[j] - t) % P
                a[j] = (a[j] + t) % P
    return a


def intt(a):
    a = list(a)
    for l in reversed(range(8)):
        n = D >> (l + 1)
        for b in range(1 << l):
            zi = ZETAS_INV[(1 << l) + b] * INV2 % P
            for j in range(2 * n * b, 2 * n * b + n):
                u, v = a[j], a[j + n]
                a[j] = (u + v) * INV2 % P
                a[j + n] = (u - v) * zi % P
    return a


def negacyclic(a, b):
    c = [0] * D
    for i in range(D):
        for j in range(D):
            s = -1 if i + j >= D else 1
            c[(i + j) % D] = (c[(i + j) % D] + s * a[i] * b[j]) % P
    return c


def matrix_seed(eid, counter):
    return shake(DST_MATRIX_SEED, bytes([PROFILE_ID]) + eid + bytes([counter]), 32)


def element(seed, kind, row, col):
    """NTT slots: the stream's 8-byte LE words below p, in order."""
    data = bytes([PROFILE_ID]) + seed + bytes([kind, row, col])
    n = 8 * D
    while True:
        out = shake(DST_MATRIX, data, n)
        words = [int.from_bytes(out[i : i + 8], "little") for i in range(0, n, 8)]
        kept = [w for w in words if w < P]
        if len(kept) >= D:
            return kept[:D]
        n *= 2


def expand(seed):
    a = [[element(seed, 0, r, c) for c in range(RANK)] for r in range(ROWS)]
    b = [element(seed, 1, 0, c) for c in range(RANK)]
    return a, b


def rank_is_full(m):
    m = [row[:] for row in m]
    for col in range(BLOCK):
        piv = next((r for r in range(col, BLOCK) if m[r][col]), None)
        if piv is None:
            return False
        m[col], m[piv] = m[piv], m[col]
        inv = pow(m[col][col], P - 2, P)
        for r in range(col + 1, BLOCK):
            f = m[r][col] * inv % P
            m[r] = [(x - f * y) % P for x, y in zip(m[r], m[col])]
    return True


def invertible(a, b):
    rows = a + [b]
    return all(rank_is_full([[rows[r][c][e] for c in range(BLOCK)] for r in range(BLOCK)]) for e in range(D))


def for_election(eid):
    for counter in range(256):
        a, b = expand(matrix_seed(eid, counter))
        if invertible(a, b):
            return counter, a, b
    raise ValueError("no invertible matrix")


def kat_digest(data):
    return shake(DST_KAT, data, 32)


def lattice_seed(key, ctx, index):
    return hashlib.shake_256(bytes([0x76, 0x02, SHAKE_KIND_SEED, index]) + key + ctx).digest(32)


def expand_r(seed):
    out = shake(DST_R, bytes([PROFILE_ID]) + seed, 24 * R_LEN)
    words = (int.from_bytes(out[i : i + 24], "little") for i in range(0, len(out), 24))
    return [bisect.bisect_right(CDT, u) - 127 for u in words]


def commit(a, b, s, r):
    """(t0 in NTT form, row-major; t1 = s + coefficients of intt(<b, r>))."""
    r_hat = [ntt([x % P for x in r[j * D : (j + 1) * D]]) for j in range(RANK)]
    t0 = []
    for row in a:
        t0 += [sum(row[j][e] * r_hat[j][e] for j in range(RANK)) % P for e in range(D)]
    u = intt([sum(b[j][e] * r_hat[j][e] for j in range(RANK)) % P for e in range(D)])
    return t0, [(x + y) % P for x, y in zip(s, u)]


def le(words):
    return b"".join(w.to_bytes(8, "little") for w in words)


def self_check():
    assert pow(PSI, 256, P) == P - 1
    x = [(i * 0x9E37_79B9_7F4A_7C15 + 3) % P for i in range(D)]
    y = [(i * i + 7) % P for i in range(D)]
    assert intt(ntt(x)) == x
    prod = intt([u * v % P for u, v in zip(ntt(x), ntt(y))])
    assert prod == negacyclic(x, y)
    ident = [[[int(r == c)] * D for c in range(RANK)] for r in range(ROWS)]
    assert invertible(ident, [[int(c == ROWS)] * D for c in range(RANK)])
    assert not invertible(ident, [ident[0][c] for c in range(RANK)])
    assert all(-127 <= x <= 127 for x in expand_r(bytes(32)))
    assert bisect.bisect_right(CDT, 0) == 0 and bisect.bisect_right(CDT, 2**192 - 1) == 254


def rust_i8(name, values):
    """rustfmt's layout: one line when it fits in 100 columns."""
    head = f"pub const {name}: [i8; {len(values)}] = ["
    line = head + ", ".join(str(v) for v in values) + "];"
    if len(line) <= 100:
        return line
    return "\n".join([head, "    " + " ".join(f"{v}," for v in values), "];"])


def rust_bytes(name, data):
    lines = [f"pub const {name}: [u8; 32] = ["]
    for i in range(0, 32, 16):
        lines.append("    " + " ".join(f"0x{v:02x}," for v in data[i : i + 16]))
    lines.append("];")
    return "\n".join(lines)


def render():
    counter, a, b = for_election(KAT_ELECTION)
    matrix = [w for row in a for poly in row for w in poly] + [w for poly in b for w in poly]
    vectors = [
        "//! Known-answer vectors: output of `scripts/lattice_ref.py`, do not edit.",
        "",
        "/// `kat_digest` of `ZETAS`, u64 LE.",
        rust_bytes("KAT_ZETAS", kat_digest(le(ZETAS))),
        "/// `kat_digest` of `ntt(x)` with `x_i = i − 128`, u64 LE.",
        rust_bytes("KAT_NTT", kat_digest(le(ntt([(i - 128) % P for i in range(D)])))),
        "/// `matrix_seed([0x11; 32], 0)`.",
        rust_bytes("KAT_MATRIX_SEED", matrix_seed(KAT_ELECTION, 0)),
        "/// The retry counter of the matrix of election `[0x11; 32]`.",
        f"pub const KAT_MATRIX_COUNTER: u8 = {counter};",
        "/// `kat_digest` of that matrix: every `a_hat` slot, then every `b_hat` slot, u64 LE.",
        rust_bytes("KAT_MATRIX", kat_digest(le(matrix))),
    ]
    cdt = b"".join(t.to_bytes(24, "little") for t in CDT)
    r = expand_r(bytes([0x22] * 32))
    t0, t1 = commit(a, b, [1, 2, 3], r)
    r2 = expand_r(bytes([0x23] * 32))
    big_r = [x + y for x, y in zip(r, r2)]
    agg = le([5, 7, 9]) + b"".join(x.to_bytes(4, "little", signed=True) for x in big_r)
    seed = lattice_seed(bytes([0x33] * 32), bytes([0x44] * 32), 3)
    vectors += [
        "/// `kat_digest` of `CDT`, three u64 LE limbs per threshold.",
        rust_bytes("KAT_CDT", kat_digest(cdt)),
        "/// `lattice_seed` of key `[0x33; 32]`, ctx `[0x44; 32]`, index 3.",
        rust_bytes("KAT_SEED", seed),
        "/// `kat_digest` of `expand_r([0x22; 32])` as bytes.",
        rust_bytes("KAT_R", kat_digest(bytes(x & 0xFF for x in r))),
        "/// The first 16 coefficients of `expand_r([0x22; 32])`.",
        rust_i8("KAT_R_HEAD", r[:16]),
        "/// `kat_digest` of the commitment to `s = [1, 2, 3]` with that `r` under the matrix above.",
        rust_bytes("KAT_COMMIT", kat_digest(le(t0 + t1))),
        "/// `kat_digest` of `S ‖ encode_r` for the openings of seeds `[0x22; 32]` (`s = [1, 2, 3]`)",
        "/// and `[0x23; 32]` (`s = [4, 5, 6]`).",
        rust_bytes("KAT_AGGREGATE", kat_digest(agg)),
    ]
    return "\n".join(vectors) + "\n"


def main(argv):
    self_check()
    text = render()
    if len(argv) == 3 and argv[1] == "--check":
        with open(argv[2], encoding="utf-8") as f:
            if f.read() != text:
                print(f"{argv[2]} differs from the reference output", file=sys.stderr)
                return 1
        return 0
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
