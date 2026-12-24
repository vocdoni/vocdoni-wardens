# Ballot proofs: from the voter's browser to one proof per election

Three crates form a pipeline. Each step takes the proofs of the previous one and produces fewer,
and the last produces one proof per election that an auditor checks in milliseconds. All three
are proofs of concept, not wired into the protocol; each crate's `STATEMENT.md` says which
checks are in-circuit.

```
voter's browser            server (hub or aggregator)              server
┌──────────────────┐       ┌──────────────────────────┐            ┌──────────────────────────┐
│ ballot-sumcheck- │ ×k    │ ballots-aggr-proof       │ ×n         │ ballots-root-proof       │
│ proof            │ ────▶ │ one shard proof per k    │ ─────────▶ │ one root proof per n     │
│ one proof per    │       │ ballot proofs            │            │ shard proofs             │
│ ballot           │       │ (Plonky3 STARK)          │            │ (Plonky3 STARK)          │
└──────────────────┘       └──────────────────────────┘            └──────────────────────────┘
   62–155 KB each              ~280 KB, 0.7 ms/ballot              ~235 KB, 3 ms/shard
```

1. **Ballot proof, in the browser.** [`ballot-sumcheck-proof`](ballot-sumcheck-proof/README.md)
   proves the ballot statement of the deployed STARK with a sumcheck argument and a hash-based
   polynomial commitment (FRI, Basefold, Ligero or WHIR). The voter proves once per ballot; the
   witness never leaves the browser. At ν = 5: 155 KB in 46 ms with Ligero at the STARK's
   dial, or 62 KB in 0.9 s with the WHIR profile proven at 100 bits; verified natively in a
   few milliseconds.

2. **Shard proof, on the server.** [`ballots-aggr-proof`](ballots-aggr-proof/README.md)
   re-verifies `k` ballot proofs natively and replays that verification inside one Plonky3
   STARK, up to 65,536 ballots per shard; an election of `N` ballots is `⌈N/k⌉` shards. A shard
   of 50,000 ballots takes 34 s on 32 threads, is 284 KB and verifies in 2.3 ms. In-circuit
   today: the sumcheck folds; the transcript, terminal identities and openings are the next
   tables.

3. **Root proof, on the server.** [`ballots-root-proof`](ballots-root-proof/README.md) takes
   exactly `n` shard proofs and makes one more Plonky3 STARK: a gate program compiled from the
   shard tables' own constraints runs the batch verifier's arithmetic at the out-of-domain
   point for every shard proof. A root over 1,000 shard proofs takes 3.1 s, is 235 KB and
   verifies in 1.9 ms. In-circuit today: that arithmetic; the openings and challenges it consumes are bound
   once the shard proofs' Blake3 transcript and Merkle paths are in-circuit too.

With every table in place, an auditor holds the election's policy and matrix, the shard shape,
`n` and a warden-signed commitment to the ballots' public values, downloads one root proof and
runs one STARK verification. Wardens, which hold the packages, can stop at the shard proofs.
Two flat levels rather than a tree because Blake3 is the only hash allowed in the proof stack
and every recursive verification pays for it bit by bit.
