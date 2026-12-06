#!/usr/bin/env python3
"""Independent vectors for tally relation v2 (src/v2/native.rs, test `python_kats`): the flag
pads, the flag-key tag, the v2 counting context and one small tally's flagged sum.

Uses only hashlib.shake_256 and integer arithmetic, no code shared with the Rust side.
Run: python3 -I crates/tally-poc/scripts/kat_v2.py
"""
import hashlib

P = 2**64 - 2**32 + 1


def sha(tag):
    return hashlib.sha256(tag.encode()).digest()


def pad_block(i, kf, j):
    x = hashlib.shake_256(bytes([0x76, 0x02, 0x0A, i]) + kf + j.to_bytes(8, "little")).digest(128)
    return [int.from_bytes(x[16 * c : 16 * c + 16], "little") % P for c in range(8)]


def pad(i, kf, k):
    return pad_block(i, kf, k // 8)[k % 8]


def flag_tag(i, kf):
    return hashlib.shake_256(bytes([0x76, 0x02, 0x0B, i]) + kf).digest(32)


def context(eid, i, freeze, chunks):
    m = b"vocdoni-wardens tally-context v2" + eid + bytes([i]) + freeze + chunks.to_bytes(4, "little")
    return hashlib.shake_256(m).digest(32)


def stream(i, key, ctx, lanes):
    x = hashlib.shake_256(bytes([0x76, 0x02, 0x04, i]) + key + ctx).digest(32 + 16 * lanes)
    return x[:32], [int.from_bytes(x[32 + 16 * f : 48 + 16 * f], "little") % P for f in range(lanes)]


def h(b):
    return '"' + b.hex() + '"'


print("    const PAD_BLOCKS: [(u8, &str, u32, [u64; 8], &str); 3] = [")
for i, j in [(3, 0), (16, 1), (1, 0x1234567)]:
    kf = sha(f"kf-{i}")
    print(f"        ({i}, {h(kf)}, {j}, {pad_block(i, kf, j)}, {h(flag_tag(i, kf))}),")
print("    ];")
eid, freeze = sha("eid-v2"), sha("freeze-v2")
print(f"    const CONTEXT: (&str, u8, &str, u32, &str) = ({h(eid)}, 7, {h(freeze)}, 5, {h(context(eid, 7, freeze, 5))});")

# One tally: warden 5, L = 2, a log of 10 entries with entry 3 excluded, two zero entries.
i, lanes = 5, 2
kf = sha("kf-tally")
excluded = [3]
log = []
for k in range(10):
    key, ctx = sha(f"key-{k}"), sha(f"ctx-{k}")
    s = [(1000 * k + 7 * l + 1) % P for l in range(lanes)]
    s[0] = P - 3 if k == 4 else s[0]
    f = [0, 1, 1, 0, P - 2, 1, 5, 0, 1, 1][k]
    hk, masks = stream(i, key, ctx, lanes)
    e = [(s[l] + masks[l]) % P for l in range(lanes)]
    log.append((key, ctx, hk, e, (f + pad(i, kf, k)) % P, f, s))
zeros = []
for d in range(2):
    key, ctx = sha(f"zkey-{d}"), sha(f"zctx-{d}")
    z = [(P - 11 * (d + 1) + l) % P for l in range(lanes)]
    hz, masks = stream(i, key, ctx, lanes)
    zeros.append((key, ctx, hz, [(z[l] + masks[l]) % P for l in range(lanes)], z))
S = [0] * lanes
for k, (_, _, _, _, _, f, s) in enumerate(log):
    if k not in excluded:
        for l in range(lanes):
            S[l] = (S[l] + f * s[l]) % P
for (_, _, _, _, z) in zeros:
    for l in range(lanes):
        S[l] = (S[l] + z[l]) % P
print(f"    const TALLY_KF: &str = {h(kf)};")
print("    /// `(K, ctx, h, e, f~)` per log entry.")
print("    const TALLY_LOG: [(&str, &str, &str, [u64; 2], u64); 10] = [")
for key, ctx, hk, e, ft, _, _ in log:
    print(f"        ({h(key)}, {h(ctx)},\n         {h(hk)}, {e}, {ft}),")
print("    ];")
print("    const TALLY_ZEROS: [(&str, &str, &str, [u64; 2]); 2] = [")
for key, ctx, hz, e, _ in zeros:
    print(f"        ({h(key)}, {h(ctx)},\n         {h(hz)}, {e}),")
print("    ];")
print(f"    const TALLY_SUM: [u64; 2] = {S};")
