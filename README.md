# vocdoni-wardens

Rust proof of concept of **masked Shamir wardens**: a voter Shamir-shares each ballot field, masks
the share for warden *i* with a PRF keyed by an ML-KEM secret encapsulated to warden *i*, and a
committee of ν wardens holds the packages under signed custody acknowledgements. After the close,
θ wardens open their shares, sum them and publish partial sums; θ partials interpolate to the
tally. Design: `docs/specs/2026-12-03-masked-shamir-wardens-design.md`. Plan:
`docs/plans/2026-12-03-masked-shamir-wardens-plan.md`.

This is a feasibility PoC for DAVINCI v3-PQ, not a product. Localhost only, no TLS, no ballot
validity proofs.

## Architecture

| Crate | Role |
|---|---|
| `wardens-crypto` | Goldilocks field, Shamir, ML-KEM-768, Blake3 hashing and mask XOF, SLH-DSA (wardens) and ML-DSA (voters, organizer) wrappers. No IO. |
| `wardens-protocol` | Canonical encodings, params, key ceremony, ballot packages, batches and custody certificates, selection, tally, wire types. No IO. |
| `wardens-hub` | HTTP API, warden WebSocket sessions, sqlite batch log, election state machine, scheduler. Binary `wardens-hub`. |
| `wardens-node` | Warden daemon: session, sqlite store, seed files, ceremony, custody, catch-up, tally, secret destruction. Binary `warden`. |
| `wardens-sdk` | Organizer, voter, sequencer and verifier clients. |
| `wardens-sim` | Voting simulator and feasibility runner (this README, below). |
| `wardens-e2e` | End-to-end tests over real sockets. |

```mermaid
flowchart LR
    Org[organizer] -->|signed params| Hub
    V[voters] -->|ballot envelopes| Seq[sequencer]
    Seq -->|batch| Hub
    Hub -->|CustodyOffer: batch packages| W[wardens 1..nu]
    W -->|CustodyAck: SLH-DSA| Hub
    Hub -->|certificate: q acks| Seq
    Org -->|close| Hub
    Hub -->|manifest, exclusion set| W
    W -->|exclusion report, partial sum| Hub
    Hub -->|result: theta partials| Ver[verifier]
    Hub -.->|log, packages, result| Ver
```

Data flow of one election:

1. The organizer fills and signs the params (committee, θ, q, census root). The hub relays a key
   ceremony. Each warden derives a fresh ML-KEM key from a seed it stores in `secrets/` and signs
   its encapsulation key. Voters and the SDK check these signatures against a **local** trusted
   warden list, never against the hub.
2. A voter builds one package (`nf` fields, shares masked per warden) and signs it. A sequencer
   submits batches. The hub appends a batch only after q distinct wardens return signed acks that
   bind the election, batch number, previous log head and batch digest.
3. On close the wardens report which packages fail their own transport check; the hub freezes one
   exclusion set. Each warden re-opens the counted packages, sums its shares and returns a partial
   sum (or sits out). The hub interpolates from the lowest θ indices and checks the rest.
4. Wardens destroy their seed when the election is terminal. Anyone can re-verify the key set,
   the log chain and certificates, the exclusion set and the tally with
   `wardens_sdk::verify_election` and the local trusted list. It does not download the packages;
   `verify_certificate_offline` checks one batch's bytes against its certificate.

## Build

```sh
cargo build --release -p wardens-sim -p wardens-hub -p wardens-node
```

Tests: `cargo test -p wardens-sim` (the three simulator unit tests). Each crate has its own tests.

## Run the hub and wardens by hand

File format for both the hub registry and a warden's trusted list: one warden per line,
`<SLH-DSA public key hex> <display name>`. The registry (hub) and the trusted file (wardens and
SDK clients) are separate files on purpose. Only the trusted file is a trust anchor.

```sh
D=~/.cache/vocdoni-wardens/demo; mkdir -p $D
for i in 1 2 3; do
  target/release/warden keygen --data-dir $D/w$i     # creates identity.key, prints the public key
done | awk '{print $1" warden-"NR}' > $D/trusted.txt
cp $D/trusted.txt $D/registry.txt

target/release/wardens-hub --listen 127.0.0.1:8700 --data-dir $D/hub --registry $D/registry.txt &
for i in 1 2 3; do
  target/release/warden run --data-dir $D/w$i --hub http://127.0.0.1:8700 --trusted $D/trusted.txt &
done
curl http://127.0.0.1:8700/v1/health
```

Both binaries stop gracefully on SIGINT or SIGTERM. Timeouts of the hub are flags
(`--ack-timeout-secs`, `--ceremony-timeout-secs`, `--report-timeout-secs`,
`--tally-deadline-secs`, `--partial-grace-secs`).

## Run the simulator

`wardens-sim run` creates an election, builds and submits ballots (voter keys and votes from
`--seed`; all ballot randomness from the OS CSPRNG), closes, waits for the result, and writes a
markdown report. It exits 0 and prints `RESULT OK` only if the hub's tally equals the expected tally
(each voter's last vote) **and** `verify_election` passes against the locally loaded trusted list.

```sh
# in-process: hub and wardens are tasks of the simulator process
target/release/wardens-sim run --nu 5 --theta 3 --q 4 --nf 16 --max-value 10 \
  --voters 10000 --revote 0.10 --batch 256 --mode in-process \
  --work-dir ~/.cache/vocdoni-wardens/sim/af1 --out docs/results/2026-12-03-af1-nu5.md

# processes: spawns target/release/wardens-hub and target/release/warden
target/release/wardens-sim run --nu 5 --theta 3 --q 4 --nf 16 --max-value 10 \
  --voters 200 --revote 0.10 --batch 256 --mode processes \
  --work-dir ~/.cache/vocdoni-wardens/sim/smoke --out ~/.cache/vocdoni-wardens/sim/smoke.md
```

`--work-dir` must be empty or absent. Other flags: `--hub-bin`, `--warden-bin`, `--seed`,
`--ack-timeout-secs` (120), `--partial-grace-secs` (2, hub default 10).
In processes mode the warden open time in the report is a local `open_share` micro-benchmark on
1,000 packages; in-process it comes from `WardenHandle::metrics`.

Results: `docs/results/2026-12-03-af1-nu5.md` (ν=5, θ=3, q=4) and
`docs/results/2026-12-03-af2-nu8.md` (ν=8, θ=5, q=6), both with 10,000 voters, 16 fields and 10 %
revotes. Package size is 6,337 bytes at ν=5 and 10,081 bytes at ν=8. Timings were taken on a shared
machine; see the notes in each file.

## Trust model and limits

- **Wardens** are assumed honest, but may be offline, slow or restart. There are no complaint
  proofs, contribution proofs or zero-blinding ceremony (Non-goals).
- **The hub** is a single honest process. It is trusted for liveness, for the content and order of
  the batch log (hence eligibility: wardens do not re-check voter signatures or the census), and
  for delivering one manifest and one exclusion set. It never holds a KEM key, share or mask, and
  it does not name warden keys: the trusted warden list is local config.
- **Voters** may be malicious only in transport (a bad KEM ciphertext gets the package excluded) or
  by copying other packages. Range and polynomial degree are not enforced; there is no ballot proof.
  `BallotValidator` is a no-proof interface in this milestone.
- **Privacy:** fewer than θ wardens plus the hub and all public data learn only the per-field tally
  of the counted set. The hub is trusted to choose the counted set honestly: wardens and
  `verify_election` check the manifest against the certified log and that `exclusion_digest`
  recomputes, and `verify_election` rejects an exclusion set that is not the union of the frozen
  signed reports, but wardens acknowledge any batch the hub offers. So "fewer than θ wardens plus
  the hub" holds only for an honest hub's counted set. Who voted, when, how often and which
  packages were excluded are public by design. Raw partial sums are safe only because the counted set is public; a port that hides voter
  identity needs v3 zero-blinding. θ = 1 gives one warden every vote and needs `allow_theta_one`.
- **Publish-once:** the hub stores one manifest and one exclusion set, immutable; each warden
  publishes at most one partial per election. There is no retally.
- **Secret lifecycle (D8):** the only persisted election secret is the per-election seed in
  `<data_dir>/secrets/<election_id>.seed` (mode 0600). Shares and KEM keys are never written. The
  seed is overwritten, fsynced and unlinked when the election is terminal, or 24 h after `end` if
  the hub is unreachable. The warden database uses `secure_delete`. **Documented limit:** this is
  logical erasure on an ordinary filesystem. SSD remapping, filesystem snapshots and backups are
  out of scope, so **exclude `secrets/` from backups**. Never restore a warden database from a
  backup during a live election: publish-once relies on it, and a restored database can sign a
  second partial over a different counted set.
- Not in scope: TLS, rate limiting, hub replication, committee selection, the DAVINCI state tree
  and on-chain parts, and backup policy of warden machines.
- Limits: ν ≤ 16, nf ≤ 16, `max_batch` 512 per batch (the simulator raises the hub's limit to its
  `--batch` if larger), 4 queued batches per election, census ≤ 10^6, body ≤ 64 MiB,
  `max_value * census_size < p`.
  Catch-up fetches the whole batch log in one response (about 32 KB per batch at q = 4, 128 KB at
  q = 16); a warden accepts at most 1 GiB, so about 33,500 batches at q = 4 and 8,400 at q = 16.
  Raise `--http-timeout-secs` if you expect logs over a few hundred MiB. Paginated catch-up is
  future work.

## Mapping to DAVINCI v3-PQ (spec D10)

| PoC | DAVINCI v3-PQ |
|---|---|
| CanonicalPackage v1 (with `voter_id`, 32-byte nonce) | v3 §5.1 CanonicalPackage (voteID, pkgCommit); the port maps `voter_id` to the slot / PQ key binding |
| `pkgDigest = H("pkg-digest", ...)` (derive_key context) | v3 §5.1 unkeyed `Blake3(CanonicalPackage)`; the port switches to v3's |
| `D_b`, `CustodyAck` (binds `batch_no`, `prev_head`), `CustodyCertificate` | proposal §4.3 (digest, ack) and §4.4 (acks verified in the ZisK batch guest; `D_b` in public outputs) |
| Hub batch log + `log_head` | L1 `ProcessRegistry` state roots + `archiveAcc` |
| Hub catch-up | warden peers / archives authenticated against `D_b` |
| Revotes, last package wins, public `voter_id` | not in the paper (its board takes one ballot per voter); v3 §5.3 / §9.2 with hidden writes and θ-gated write logs |
| `select_counted` + exclusion set from honest reports | v3 §9.2 / §10.1 with complaint proofs |
| Raw partial sums, no zero-blinding | v3 §10.3 zero-blinding, mandatory once `voter_id` is hidden |
| Sit-out rule | v3 §9.2 "complains in time or sits out" |
| `BallotValidator` (no proof) | v3 §6 ballot STARK, or the light-validity / VOLE alternatives |
| Per-election KEM keys, crypto-shredded seed | v3 §4 per-epoch registered keys (to be reconciled in v3) |

Follow-up before deployment: `Fp` add, sub and mul are variable-time; replace them with a
branch-free Goldilocks reduction (2^64 ≡ 2^32 − 1) before any deployment where a warden shares a
host with untrusted code.
