#!/usr/bin/env python3
"""Independent vectors for the selection proof's native reference (src/native.rs, `python_kats`).

Uses only hashlib.shake_256 and integer arithmetic, no code shared with the Rust side.
Run: python3 -I crates/selection/scripts/kat.py
"""
import hashlib

P = 2**64 - 2**32 + 1


def sha(tag):
    return hashlib.sha256(tag.encode()).digest()


def handle(eid, vid, rho):
    return hashlib.shake_256(bytes([0x76, 0x02, 0x07, 0x00]) + eid + vid + rho).digest(32)


def tag(i, key):
    return hashlib.shake_256(bytes([0x76, 0x02, 0x0B, i]) + key).digest(32)


def pads(i, key, j):
    x = hashlib.shake_256(bytes([0x76, 0x02, 0x0A, i]) + key + j.to_bytes(8, "little")).digest(128)
    return [int.from_bytes(x[16 * c : 16 * c + 16], "little") % P for c in range(8)]


print("const KAT_HANDLES: [(&str, &str, &str, &str); 3] = [")
for n in range(3):
    eid, vid, rho = sha(f"eid-{n}"), sha(f"vid-{n}"), sha(f"rho-{n}")
    print(f'    ("{eid.hex()}", "{vid.hex()}",\n     "{rho.hex()}", "{handle(eid, vid, rho).hex()}"),')
print("];")
print("const KAT_PADS: [(u8, &str, &str, u64, [u64; 8]); 3] = [")
for i, j in [(1, 0), (5, 3), (16, 70000)]:
    key = sha(f"kf-{i}")
    print(f'    ({i}, "{key.hex()}", "{tag(i, key).hex()}", {j},')
    print(f"     {pads(i, key, j)}),")
print("];")
