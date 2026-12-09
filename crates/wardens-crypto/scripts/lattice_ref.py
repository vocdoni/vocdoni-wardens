#!/usr/bin/env python3
"""Independent reference of wardens-crypto's lattice ring and matrix (src/lattice).

    python3 -I scripts/lattice_ref.py               prints src/lattice/kat_vectors.rs
    python3 -I scripts/lattice_ref.py --check FILE  exits 1 when FILE differs from that output

Integers mod p and hashlib.shake_256 only; self-checks run before any output.
"""
import hashlib
import sys

P = 2**64 - 2**32 + 1
D, ROWS, RANK, BLOCK = 256, 5, 18, 6
PROFILE_ID = 0x01
PSI = 0x1905_D02A_5C41_1F4E
DST_MATRIX_SEED = b"vocdoni-wardens v1 lattice-matrix-seed"
DST_MATRIX = b"vocdoni-wardens v1 lattice-matrix"
DST_KAT = b"vocdoni-wardens v1 lattice-kat"
KAT_ELECTION = bytes([0x11] * 32)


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
