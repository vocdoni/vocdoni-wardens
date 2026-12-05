#!/usr/bin/env python3
"""Independent vectors for the tally PoC's native reference (src/native.rs, test `python_kats`).

Uses only hashlib.shake_256 and integer arithmetic, no code shared with the Rust side.
Run: python3 -I crates/tally-poc/scripts/kat.py
"""
import hashlib

P = 2**64 - 2**32 + 1


def sha(tag):
    return hashlib.sha256(tag.encode()).digest()


def stream(i, key, ctx, lanes):
    x = hashlib.shake_256(bytes([0x76, 0x02, 0x04, i]) + key + ctx).digest(32 + 16 * lanes)
    masks = [int.from_bytes(x[32 + 16 * f : 48 + 16 * f], "little") % P for f in range(lanes)]
    return x[:32], masks


def commit(i, t, k, s, r):
    msg = bytes([0x76, 0x02, 0x05, i]) + t + k.to_bytes(4, "little")
    msg += b"".join(v.to_bytes(8, "little") for v in s) + r
    return hashlib.shake_256(msg).digest(32)


def context(eid, i, lanes, entries, chunks):
    d = b"vocdoni-wardens tally-set v1" + bytes([lanes]) + len(entries).to_bytes(8, "little")
    for ctx, e, h in entries:
        d += ctx + b"".join(x.to_bytes(8, "little") for x in e) + h
    digest = hashlib.shake_256(d).digest(32)
    m = b"vocdoni-wardens tally-context v1" + eid + bytes([i]) + digest + chunks.to_bytes(4, "little")
    return hashlib.shake_256(m).digest(32)


def case(i, lanes, n):
    keys = [sha(f"key-{lanes}-{v}") for v in range(n)]
    ctxs = [sha(f"ctx-{lanes}-{v}") for v in range(n)]
    shares = [[(1000 * v + 17 * l + 3) % P for l in range(lanes)] for v in range(n)]
    # One share near p, so e wraps.
    shares[0][0] = P - 5
    s_in = [(7 * l + 11) % P for l in range(lanes)]
    r_in, r_out = sha(f"r_in-{lanes}"), sha(f"r_out-{lanes}")
    hs, es = [], []
    for v in range(n):
        h, masks = stream(i, keys[v], ctxs[v], lanes)
        hs.append(h)
        es.append([(shares[v][l] + masks[l]) % P for l in range(lanes)])
    s_out = [(s_in[l] + sum(shares[v][l] for v in range(n))) % P for l in range(lanes)]
    # Chunk k = 1 of 3 over a counted set of exactly these entries.
    eid = sha(f"eid-{lanes}")
    t = context(eid, i, lanes, list(zip(ctxs, es, hs)), 3)
    print(f"    Kat {{ warden: {i}, lanes: {lanes}, eid: \"{eid.hex()}\", t: \"{t.hex()}\",")
    print(f"        c_in: \"{commit(i, t, 1, s_in, r_in).hex()}\",")
    print(f"        c_out: \"{commit(i, t, 2, s_out, r_out).hex()}\",")
    print(f"        s_in: &{s_in}, s_out: &{s_out},")
    print(f"        r_in: \"{r_in.hex()}\", r_out: \"{r_out.hex()}\",")
    print("        ballots: &[")
    for v in range(n):
        print(f"            (\"{keys[v].hex()}\", \"{ctxs[v].hex()}\",")
        print(f"             \"{hs[v].hex()}\", &{es[v]}),")
    print("        ] },")


for i, lanes, n in [(3, 1, 2), (1, 2, 3), (16, 6, 3)]:
    case(i, lanes, n)
