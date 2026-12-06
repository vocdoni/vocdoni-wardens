#!/usr/bin/env python3
"""Independent vectors for the zero crate's native reference (src/native.rs, test `python_kats`):
the dealer handle t_d and one zero sharing's e and h for a given ctx (ctx itself is BLAKE3).

Uses only hashlib.shake_256 and integer arithmetic, no code shared with the Rust side.
Run: python3 -I crates/zero/scripts/kat.py
"""
import hashlib

P = 2**64 - 2**32 + 1


def sha(tag):
    return hashlib.sha256(tag.encode()).digest()


def dealer_handle(eid, d):
    return hashlib.shake_256(bytes([0x76, 0x02, 0x0C, 0x00]) + eid + bytes([d])).digest(32)


def stream(i, key, ctx, lanes):
    x = hashlib.shake_256(bytes([0x76, 0x02, 0x04, i]) + key + ctx).digest(32 + 16 * lanes)
    return x[:32], [int.from_bytes(x[32 + 16 * f : 48 + 16 * f], "little") % P for f in range(lanes)]


def h(b):
    return '"' + b.hex() + '"'


print("    pub(super) const HANDLES: [(&str, u8, &str); 3] = [")
for d in [1, 7, 16]:
    eid = sha(f"eid-{d}")
    print(f"        ({h(eid)}, {d}, {h(dealer_handle(eid, d))}),")
print("    ];")

# nu = 5, theta = 3 (degree 4), L = 2.
nu, theta, lanes = 5, 3, 2
deg = 2 * (theta - 1)
ctx = sha("zero-ctx")
coeffs = [[(1000003 * (l + 1) * (k + 1) + P - 17) % P for k in range(deg)] for l in range(lanes)]
print(f"    pub(super) const CTX: &str = {h(ctx)};")
print(f"    pub(super) const COEFFS: [[u64; {deg}]; {lanes}] = {coeffs};")
print(f"    /// `(K_i, h_i, e_i)` for i = 1..={nu}.")
print(f"    pub(super) const WARDENS: [(&str, &str, [u64; {lanes}]); {nu}] = [")
for i in range(1, nu + 1):
    key = sha(f"zero-key-{i}")
    hi, masks = stream(i, key, ctx, lanes)
    e = []
    for l in range(lanes):
        z = sum(c * pow(i, k + 1, P) for k, c in enumerate(coeffs[l])) % P
        e.append((z + masks[l]) % P)
    print(f"        ({h(key)},\n         {h(hi)}, {e}),")
print("    ];")
