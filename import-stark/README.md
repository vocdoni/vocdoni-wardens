# vocdoni-wardens-stark

A zero-knowledge STARK for one ballot of vocdoni-wardens, the masked Shamir voting protocol. The
voter proves, in WASM or natively, that the ballot package is well formed and that the voter holds
a credential from the election's CSP. The hub checks the proof before it admits the ballot. The
proof reveals nothing about the vote, the weight or the credential beyond what the package already
shows.

The proof is a Plonky3 0.8.0 batch STARK over Goldilocks: six tables linked by LogUp buses,
with hiding FRI and BLAKE3 Merkle trees. There is no Poseidon anywhere in the build.

## What the proof shows

A voter sends the hub a package: for every warden `i`, masked shares `e_i` and a commitment
`h_i`, plus an ML-KEM ciphertext that carries the warden's key `K_i`. The proof shows the
following about that package, with everything secret kept private (the votes, the weight, the
Shamir polynomials, the keys `K_i` and the credential signature).

1. The voter has a CSP credential. The election's CSP signed, with ML-DSA-65, the raw tuple
   `eid || voter_id || weight` (weight as a u64, little endian), for the voter_id of the voter's
   enrolment secret (item 5). There is no credential digest:
   the tuple goes straight into `μ`. The whole FIPS 204 verification runs in the STARK: `μ = SHAKE256(tr || 0 || 0 || M)`, the lattice
   relation `A·z − c·t1·2^13`, the norm bound `‖z‖∞ ≤ 524091`, Decompose and UseHint, at most 55
   hints, `c̃ = SHAKE256(μ || w1Encode(w1))`, and `c = SampleInBall(c̃)` with every rejected and
   accepted byte enforced. The weight in the tuple is the weight the ballot uses.
2. The ballot follows the election's rules (the DAVINCI ballot modes). There are `n` fields,
   each value in `[min_value, max_value]`, values unique if the mode asks for it, and a cost
   `Σ v^e` within `[min_value_sum, limit]`. The limit is the voter's weight when
   `cost_from_weight` is set, `max_value_sum` otherwise. The weight is in `[1, max_weight]`.
3. The values are packed correctly. The `n` values, or `weight·v` when the election is
   weighted, go into a few field elements ("lanes"), `k` slots of `B` bits each (see
   [Packing](#packing)).
4. The package is a correct masked Shamir sharing of those lanes. For each lane there is a
   polynomial `f` of degree below the threshold `θ`, with `f(0)` the lane, and warden `i` gets the
   share `s_i = f(i)`. Warden `i` has one SHAKE256 stream (package v3), keyed with `K_i` and bound
   to the ballot through `ctx`: its first 32 bytes are the commitment `h_i` and the next 16-byte
   chunks the masks, so `e_i = s_i + mask_i`. `h_i` binds `K_i` only, not the shares. Each warden's
   stream is one Keccak permutation in the STARK. `ctx` is `BLAKE3(eid || t || nonce)` under the
   wardens `ballot-ctx` tag, with `t` the handle of item 5; the verifier computes it from the
   package, and the proof never contains it as a free value.
5. The voter_id is the voter's, and stays hidden (ballot proof v4, hidden revotes). The voter
   generates and keeps a 32-byte enrolment secret `sk_v`; `voter_id =
   SHAKE256(76 02 08 00 || sk_v)[0..32]` is what the CSP signs, so the CSP, which never sees
   `sk_v`, cannot vote for an enrolled voter. The package carries, where it used to carry
   voter_id, the handle `t = SHAKE256(76 02 07 00 || eid || voter_id || rho)[0..32]`, with `rho`
   32 fresh random bytes per submission. The STARK derives voter_id from `sk_v`, uses that same
   voter_id in the credential tuple and in `t`, and makes `t` public; `sk_v`, `rho` and voter_id
   stay private, so two submissions of one voter do not link through the proof or `t`. Each is
   one more Keccak permutation.

Together these are the seven checks of the masked-shares paper: the vote range comes from the
ballot mode, the degree bound and the shares from item 4, the masks and their origin from the
public `e_i` and `h_i`, and freshness from `eid`, `t` and `nonce`, which go into `ctx` and so into every hash.
A voter who shifts the shares by `δ_i = g(i)` (the attack that moves the tally) fails item 4.

The public inputs are the policy digest, `eid`, the handle `t`, `nonce`, `ctx`, the package digest
(the wardens `pkg_digest` of the whole package, ciphertexts included), every `e_i` and every
`h_i`. The verifier rebuilds them from the package and its own copy of the policy. It never reads
them from the proof.

### Why ML-KEM is not in the circuit

The STARK does not prove that the ciphertext for warden
`i` really carries `K_i`. It does not need to. When warden `i` decapsulates `K_i`, it recomputes
the stream and accepts only if `h_i` matches, and the proof has already tied `h_i` and the mask to
the same `K_i`, so `e_i − mask_i` is the share the proof shows. A bad ciphertext only stops that
warden from opening the voter's own ballot. It cannot move another ballot or the tally. Leaving
ML-KEM out keeps the proof much smaller.

`h_i` does not hash the shares, so it does not protect `e_i`: an `e_i` changed after proving
opens at the warden to a shifted share instead of being refused. `e_i` is bound by the
proof's public values and the package digest, so the changed package fails verification against
its proof; but only the hub verifies, and nobody keeps the proofs to check later (see the trust
model below).

The ciphertexts are still bound to the proof, through the package digest in the public inputs.
No constraint reads that digest; the Fiat-Shamir transcript binds it. A relay that changes or swaps
a ciphertext therefore gets the proof rejected and cannot have an honest ballot excluded at the
tally, even without the voter's signature over the package.

`crates/circuit/STATEMENT.md` is the exact statement: every table, column and constraint group
with its ID, and why each group is sound.

## Levels

The policy's level byte is 0, the only level: nothing of the credential is public. Any other
byte is refused when the policy is decoded.

## Parameters and limits

The policy (`ballot::params::StarkElectionParams`) holds the wardens election parameters, the
CSP public key, the ballot mode, `max_weight` and the level. `validate` refuses anything outside
these bounds:

- `n` (number of fields): 1 to 8.
- Cost exponent `e`: 1, 2 or 3.
- `max_value < 2^20` and `min_value ≤ max_value`.
- `n · max_value^e`, `max_value_sum` and `min_value_sum` are all below `2^62`. Every value, cost
  and comparison in the proof is then an exact integer, with no wrap-around modulo `p`.
- `max_value_sum ≥ 1` unless the cost limit is the weight. A zero never turns the limit off.
- `weighted` and `cost_from_weight` cannot both be set.
- `1 ≤ max_weight ≤ 2^32 − 1`. Up to 16 wardens, threshold `θ ≤ ν`, census up to 1,000,000.
- At most 6 lanes (`L`, below): the masks of one warden are the six 16-byte fields of one
  SHAKE256 squeeze block. With one slot per lane (`B ≥ 32`), 7 or 8 fields give 7 or 8 lanes and
  the policy is refused (`PolicyError::Lanes`).

### Packing

The lanes add up over all voters, so a slot must hold the tally, not just one ballot:

```
S_max = max_value · (weighted ? max_weight : 1)    largest value one ballot puts in a slot
T_max = census_size · S_max                         largest slot tally
B     = bit length of T_max                         bits per slot
k     = floor(63 / B)                               slots per lane (k ≥ 1, else refused)
L     = ceil(n / k)                                 lanes
```

Field `j` goes to lane `j / k`, slot `j % k`: `lane_l = Σ t_j · 2^(B·slot)`, with `t_j = weight·v_j`
when weighted and `v_j` otherwise. Every lane tally stays below `2^63 < p`, so the wardens' sum
never wraps. The wardens' `num_fields` is `L` and their `max_value` is the largest per-ballot lane
value. The validator checks both against the policy.

Worked example (the e2e election): 8 fields, values 0 to 3, weighted, `max_weight = 10`, 24 voters.
`S_max = 3 · 10 = 30`, `T_max = 24 · 30 = 720`, so `B = 10`, `k = 6`, `L = 2`. A voter of weight 7
voting `[1, 2, 0, 3, 1, 0, 2, 3]` has `t = [7, 14, 0, 21, 7, 0, 14, 21]`, so
`lane_0 = 7 + 14·2^10 + 0·2^20 + 21·2^30 + 7·2^40 + 0·2^50` and `lane_1 = 14 + 21·2^10`. The decoder
splits each lane tally back into 10-bit slots.

### Census and election setup order

The census is a registration census. The order is: compute the election ID, issue the CSP
credentials (each voter derives its voter ID from its enrolment secret and gives the CSP only the
ID; issuance collects the IDs), fix the census from those IDs, register the policy
with the hub's `StarkValidator` (and, in a verified election, with every warden's), then create
the election. A credential issued after the census was fixed is still valid, but the hub refuses
that voter as not in the census. With the production binaries, registering means installing the
policy file ([Running a verified deployment](#running-a-verified-deployment)).

### Trust model: who verifies proofs

The hub runs `circuit::validator::StarkValidator` as its `BallotValidator`. It admits a package
only with a valid proof. In a plain election the wardens do not verify proofs; they trust the
hub, as in vocdoni-wardens today. A malicious hub could skip the check, or change a ballot's `e_i`
after checking it: the wardens would open shifted shares and the tally would move. A verified
election removes that trust: every warden checks every proof too, and the tally is proven (see
[Verified tally (PoC)](#verified-tally-poc)). The voter SDK (`circuit::voter::build_ballot`)
verifies its own proof before it returns the envelope, because one bad envelope makes the hub
reject its whole batch.

## Verified tally (PoC)

A voter can check that its ballot was counted without trusting the hub. The election's params
carry `FLAG_VERIFIED` (vocdoni-wardens README, "Verified mode" and "Verified tally"), and the
policy is registered with that flag, so it is part of the circuit's params digest. Then:

- The hub and every warden run their own `StarkValidator`. A warden acks custody of a batch only
  after every ballot proof in it verifies against the package it stores.
- A package a warden cannot open is resolved at admission: the warden NACKs it at custody, the
  hub holds it in quarantine and logs the rest of the batch at once, and the warden's complaint
  proof rejects it during voting ([Proven complaints](#proven-complaints)).
- After the close each warden signs a Ready that lists the final packages it still cannot open
  (the residual, for example packages logged while it was offline), each with a complaint proof.
  The hub
  freezes on a quorum
  r = ⌊(ν + θ − 1) / 2⌋ + 1 of Ready messages (ν = 5, θ = 3: 4), and r wardens sign the freeze
  over the counted set: each voter's last package, minus the packages those Ready messages list.
  A warden publishes its partial sum only with the tally proof of
  `crates/tally-poc`, which shows, with the keys `K_v` private, that the sum is
  `Σ_v (e_v − mask_v)` over exactly those packages. `tally_poc::wardens` plugs that proof into
  the wardens `TallyProver` and `TallyVerifier` traits (`eid` and `L = num_fields` from the
  params). The hub drops a partial whose proof fails, and the tally comes from the others.
- The voter runs `wardens_sdk::verify_ballot_counted` with its receipt (the package digest), the
  params it voted under and the trusted warden keys, on data from the hub or any mirror.

```mermaid
flowchart LR
    V[Voter] -->|package + ballot STARK| H[Hub]
    H -->|custody offer + proofs| W[Wardens x ν]
    W -->|STARK ok: custody acks or NACKs| H
    W -->|complaint proofs, during voting| H
    H -->|freeze request| W
    W -->|Ready + residual complaints| H
    W -->|r freeze acks| H
    W -->|partial sum + tally proof| H
    H -->|log, freeze cert, packages, proofs| V
    V -->|verify_ballot_counted| R[Counted / NotCounted / NotFound]
```

`Counted` establishes that the receipt's package is in the log under the freeze certificate of
r wardens, that it is its voter's last package and not excluded, and that every published
partial sum is proven over counted entries the voter rebuilt from the logged packages. So the
published tally contains the ballot's shares exactly as its ballot STARK bound them, and every
counted ballot passed the STARK at each warden that acked it. Given a `StarkValidator`, the SDK
also fetches every logged package's ballot proof and verifies it, so ballot validity need not rest
on the wardens (`fetch_verified_election_data(.., true)` and `Some(&validator)`).

What stays trusted:

- Liveness. The hub can stall or drop a ballot before custody (the voter then has no custody
  certificate and resubmits). The freeze needs r Ready messages and r acks, so ν − r wardens may
  be down at the close (ν = 5, θ = 3: one). Voters can fail the election only with more
  residual bad packages than the targeted wardens can prove by `ready_deadline`
  ([Proven complaints](#proven-complaints)).
- Eligibility. The CSP decides who gets a credential, and so who may vote and with what weight.
- A late option on a bad ballot. A voter that sends a bad ciphertext on purpose, with the warden
  it targets (which can leave its complaint out) or with the hub (which picks the Ready messages
  in the freeze), decides after the close whether that one package counts.
- Complaint soundness and key generation. A false complaint would censor one ballot, so
  exclusions rest on the complaint proof's soundness (about 100 bits conjectured) and on honest
  ML-KEM key generation: a warden whose key has all coefficients ±2 raises the decryption failure
  of honest ballots to about 2^-42 and can get random ones, not chosen ones, excluded.
- Privacy. Fewer than θ wardens learn nothing about a vote; θ colluding wardens can open any
  ballot. The tally and complaint proofs are zero knowledge and reveal no share, key or subtotal.

What it no longer trusts: wardens for exclusions. A package is rejected or excluded only with a
valid complaint, which an honest package does not have, so no set of wardens can keep it out (a
lying NACK delays it, and keeps it out only if re-admission is still behind when the close
runs), and a voter who sends
bad ciphertexts only gets its own ballot out. `NotCounted(Excluded)` and a `Rejected` status rest
on a complaint proof the voter checks itself (`verify_ballot_counted`, `verify_rejection`).

Tally proof cost (`crates/tally-poc/README.md`, one 680-ballot chunk, the protocol's unit):

| Profile | Prove, 1 thread / 32 threads | Verify | Proof | Peak RSS |
|---|---|---|---|---|
| P16 | 21.45 s / 4.03 s | 77 ms | 0.76 MB | 11.9 GB |
| P8 | 12.82 s / 2.43 s | 49 ms | 1.09 MB | 6.1 GB |

Cost is linear in the counted ballots: a million per warden is 1,471 chunks, about 8.8 CPU-hours
and 1.12 GB of proof at P16 (5.2 hours and 1.60 GB at P8), and each warden proves its own sum.
A verifier pays the verify column once per chunk and warden.

The test is `crates/e2e/tests/verified.rs`: ν = 5, θ = 3, 12 weighted voters in three batches
with two revotes, every warden with its own `StarkValidator` and the real tally and complaint
provers. It checks a freeze with all five Ready messages and four acks, five proven sums,
`verify_verified_election`, `Counted` for every voter's last
receipt, `NotCounted(Superseded)` for the two overwritten ones and `NotFound` for a random digest,
each with the SDK's ballot audit, which a mirror's altered ballot proof fails. Three more runs show
a warden that signs its sum plus one with the proof of its true sum, and one that replays another
warden's proof, rejected by the hub with the tally still verified; a hub that alters `e` in a
custody offer; and a hub that replays a voter's earlier package, with its valid proof, next to the
re-vote. The last two get no custody (`InsufficientCustody`). The complaint runs are under
[Proven complaints](#proven-complaints); the nine take about 55 s together on two test threads
(32 cores, 9 GB peak RSS).

PoC limits: lanes are at most six, as for the ballot proof.

### Proven complaints

The ballot STARK binds the ML-KEM ciphertexts but does not prove them
([Why ML-KEM is not in the circuit](#why-ml-kem-is-not-in-the-circuit)), so a voter can send a
valid ballot proof whose `ct_i` warden `i` cannot open. That warden proves a complaint with
`crates/complaint`: a zero-knowledge STARK that FIPS 203
decapsulation of `ct_i` under warden `i`'s key does not give a key whose stream under the ballot's
ctx starts with `h_i`. Public: the warden's signed `ek`, `ct_i`, `i`, ctx and `h_i`, all rebuilt by
the checker from the verified key set and the logged package. Private: KeyGen's seed `d`, from
which the proof re-derives the key `ek` encodes, and every intermediate value. Either the
re-encryption of the decrypted message differs from `ct_i` (then the warden's key is the
implicit-rejection key `J(z || ct)`, which matches `h_i` only with the warden's secret `z`), or its
key `K'` gives a stream that misses `h_i`. An honest package has no valid complaint (decryption
failure 2^-164.8 for an honestly generated key); a copied ciphertext under another ctx has one,
which shows only that the copier's `h_i` is wrong. `complaint::wardens` plugs the proof into the
wardens `ComplaintProver` and `ComplaintVerifier` traits, refusing an index outside `1..=ν`.

The witness is the warden's decapsulation key for the whole election, proved on statements a
voter chooses, so each proof is zero knowledge on its own: hiding FRI with salted Merkle leaves,
the blind ring over the LogUp terminals, only the statement digest as public value, prover
randomness hedged with the seed and the statement (a broken OS RNG alone cannot repeat salts), and
witness code with a fixed shape that does not branch on secrets (`crates/complaint/README.md`,
"Zero knowledge").

Complaint proof cost (`crates/complaint/README.md`, one complaint per proof):

| Profile | Prove, 1 thread / 32 threads | Verify | Proof | Peak RSS | Conjectured bits |
|---|---|---|---|---|---|
| P16 | 0.90 s / 0.20 s | 25 ms | 1.25 MB | 0.57 GB | 101.47 |
| P8 | 0.57 s / 0.15 s | 25 ms | 1.81 MB | 0.32 GB | 100.33 |

Complaints are resolved at admission (vocdoni-wardens README, "Admission-time complaints").
Before it acks a verified batch each warden opens every package; if one does not open it acks
nothing and sends a signed `CustodyNack`. The hub moves the NACKed packages to a quarantine, logs
the rest of the batch at once and tells the submitter which ones it holds
(`BatchCommittedResponse.quarantined`). The warden proves the complaint in the background and
uploads it during voting; the hub checks it once and rejects the package for good.
`GET /packages/{digest}` then answers `Rejected { index, proof }`, which anyone checks with
`wardens_sdk::verify_rejection` against the verified key set. After a custody quorum the batch
commits once every connected warden whose NACK still counts has answered, or after `nack_grace`
(10 s); a warden that leaves `silent_batches` (3) first offers in a row unanswered by their commit
is flagged silent and not waited for until a signed answer to a recent offer clears the flag. A
held package with no valid complaint after `quarantine_timeout` (2 min) is offered again (its
NACKing wardens then ack nothing and q others must), one re-admission offer per worker step
between queued batches, windows of held packages and packages offered alone in turn, and stays
held until a batch logs it; one not logged backs off (2, 4, 8, 16, then every 32 min). A close
requested while packages are held answers `Ready` and runs once none is, waiting at most
`tally_deadline` from the close request or the scheduled end. So a lying NACK delays an honest
ballot and keeps it out only if re-admission is still behind when the close runs: a liar's 1,000
held honest packages need about 64 re-admission offers, a minute or two at release speed
(vocdoni-wardens README, "Admission-time complaints"). Abuse is bounded: a full
quarantine (`max_quarantine`, 10,000) refuses the package to its submitter
(`BatchCommittedResponse.refused`); one warden's NACKs hold at most `max_held_per_warden` (1,000)
packages; each package it NACKed that is logged without its valid complaint is a strike, and at
`max_unproven_nacks` (8) unreversed strikes its NACKs are ignored until late proofs reverse them;
a voter with `max_rejected_per_voter` (3) rejected packages has the next ones refused
(`TooManyRejected`).

This removes the two-malicious-voters failure (wardens gate audit H1). A report used to be an
unproven claim, so a package was excluded only when ν − θ + 1 wardens reported it. Two voters
sending bad ciphertexts to disjoint sets of ν − θ wardens then stayed counted while too many
wardens could not open them, and the election ended without a tally. Now one valid complaint
rejects a package, and every warden that cannot open it can prove one, so every warden can open
every logged package unless it missed that package's admission. A lying warden gains nothing:
its complaint over an honest package does not verify, and the hub refuses it for the rest of the
election.

The residual is what reaches the close: every bad final package logged without its targeted
warden's proof. That is a package logged while the warden was offline at its admission (it proves
it after catching up, and its Ready lists it for exclusion at the freeze), one it NACKed when its
NACKs no longer held (beyond `max_held_per_warden`, after `max_unproven_nacks` strikes, or later
than `nack_grace`), and one re-admitted after `quarantine_timeout` because its proving was behind
(more than about 530 bad packages aimed at it within one `quarantine_timeout` with 4 threads).
Bad packages sent while every warden is online and keeping up cost the close nothing. The election fails only if, for each of ν − r + 1 targeted wardens, its residual
exceeds what it proves before `ready_deadline` (default 30 min): about `complaint_threads` × (time
left after it caught up) / 0.9 s at P16, so about 4 × 1800 / 0.9 ≈ 8,000 packages for a warden
back at the close with 4 threads and 64,000 with 32 cores, and only while q of the other wardens
can still ack them at admission (vocdoni-wardens README, "Sizing"). Each bad package needs its own
census credential and a valid ballot proof, and its handle opens to a census voter_id at the hub.

Five runs in `crates/e2e/tests/verified.rs` use the real ballot, complaint and tally proofs at
ν = 5, θ = 3 (ignored until the wardens package v4 lands; see [Measured numbers](#measured-numbers)):

- Rejected at admission. Voter 6 swaps the ciphertexts of wardens 1 and 2 for fresh ones, voter 7
  flips a bit in those of wardens 3 and 4, and voter 8 copies voter 0's ciphertexts of wardens 4
  and 5, each with a valid ballot proof built after the edit, in one batch with six honest
  ballots. The six are logged at once and the three are quarantined; each is `Rejected` during
  voting with a proof that `verify_rejection` accepts and that fails against voter 0's package,
  and a resubmission is refused. The election finishes with the honest tally and nothing excluded,
  `verify_verified_election` with the SDK ballot audit passes, and `verify_ballot_counted` answers
  `Counted` for the six honest voters, voter 0 included, and `NotFound` for the three.
- A lying NACK. Warden 1 NACKs voter 0's honest package and uploads a valid proof of the statement
  with one bit of `h` flipped. The hub refuses it, offers the package again after a 3 s
  `quarantine_timeout`, the others log it, and voter 0 is `Counted`.
- The residual. Warden 5 is down while two packages only it cannot open are logged. Back, it
  catches up and uploads both complaints during voting; the freeze excludes them
  (`NotCounted(Excluded)`), the election finishes, and an offline check fails once a held
  complaint is moved to the other package.
- A forged Ready. Warden 2 lists voter 0's package at the close with a forged complaint; the hub
  refuses its Ready, freezes from the other four, and voter 0 is counted.
- One warden down at the close. The other four freeze, certify and tally.

## Architecture

| Crate | What it holds |
|---|---|
| `crates/ballot` | No Plonky3. Ballot modes and their native check, policy and its digest, packing and the tally decoder, public-value layout, witness encoding, and the native references: `shake_ref` (the per-warden SHAKE256 stream permutation that gives `h_i` and the masks), `handle` (`voter_id_from_secret` and the handle `t`), `keccak_ref`, `mldsa_ref` (ML-DSA-65 verification that records the witness), `rq_ref` and `cspvk` (the constants derived from the CSP key). |
| `crates/circuit` | The tables, the statement, the prover and verifier (`ElectionCircuit`), the proof wire format, the hub's `StarkValidator` and the voter's `build_ballot`. `STATEMENT.md` documents the AIR. |
| `crates/wasm` | The wasm-bindgen entry `prove(policy, package, witness, credential)`, its timed variant, and the timing harness (`run.mjs`, examples `fixture`, `native`, `verify`). |
| `crates/tally-poc` | The warden tally proof: one chunk proves that warden `i`'s shares of `n` counted ballots move a committed subtotal forward, chained into one proof per warden; `tally_poc::wardens` implements the wardens `TallyProver` and `TallyVerifier` with it. `README.md` has the statement and the numbers. |
| `crates/complaint` | Proven complaints: a zero-knowledge proof that warden `i`'s ML-KEM-768 decapsulation of a package's ciphertext does not reproduce its `h_i`, revealing nothing else, with the native ML-KEM reference and its ml-kem 0.3.4 differentials. `complaint::wardens` implements the wardens `ComplaintProver` and `ComplaintVerifier` with it. `README.md` has the relation, the constraints and the numbers. |
| `crates/node` | The production binaries `wardens-hub-verified` and `warden-verified`: the stock wardens daemons with the `StarkValidator`, the tally proof and the complaint proof always injected, and election policies loaded from a directory ([Running a verified deployment](#running-a-verified-deployment)). |
| `crates/e2e` | The end-to-end tests: CSP issuance, a real hub and five warden nodes in one process, the tally (`full.rs`) and the verified tally with proven complaints and voter receipts (`verified.rs`). |
| `vendor/p3-goldilocks` | `p3-goldilocks` 0.8.0 with only the Poseidon files removed (`UPSTREAM.md`, checked by `scripts/check-vendor.sh`). |

The vocdoni-wardens crates come in as git dependencies pinned to
[vocdoni-wardens](https://github.com/vocdoni/vocdoni-wardens) commit `2b64437` on the
`feat/verified-tally` branch (package version 3, where one SHAKE256 stream per warden gives its
masks and `h_i`; verified mode, the freeze certificate, the tally and complaint proof hooks, the
Ready quorum freeze, replay refusal, and admission-time NACKs, quarantine, complaints, NACK
strikes, fair re-admission with backoff and the close that waits for held packages; protocol
version 2, hub schema 6). To work on both repos at once, point the six entries in the root
`Cargo.toml` at a local checkout with `path = "../vocdoni-wardens/crates/…"`.

The proof has six tables. Each one does one job and passes values to the others over LogUp
buses with tagged tuples:

| Table | Rows | Job |
|---|---|---|
| T_ballot | 128 | Ballot-mode rules, weight range, packing |
| T_tmss | 128 | Shamir evaluation, the SHAKE256 stream block of each warden (`h_i` and masks), voter_id from `sk_v`, the handle `t`, credential tuple |
| T_keccak | 512 or 1024 | `10 + ν + 2` Keccak-f permutations (upstream `KeccakAir`, unmodified) |
| T_sponge | 256 | SHAKE256 absorb and squeeze for `μ`, `c̃` and the SampleInBall block (ten permutations) |
| T_sib | 256 | SampleInBall, step by step, with FIPS 204 rejection |
| T_poly | 256 | `A·z − c·t1·2^13` at the 256 roots of `X^256 + 1`, norm bounds, Decompose, UseHint, `w1` |

```mermaid
flowchart LR
  Ballot["T_ballot<br/>mode rules, packing"]
  Tmss["T_tmss<br/>Shamir, stream blocks, voter_id, handle, credential tuple"]
  Keccak["T_keccak<br/>Keccak-f"]
  Sponge["T_sponge<br/>SHAKE256"]
  Sib["T_sib<br/>SampleInBall"]
  Poly["T_poly<br/>ML-DSA lattice check"]

  Ballot -- "ballot_out (weight, lanes)" --> Tmss
  Keccak -- "keccak (permutation in/out)" --> Tmss
  Tmss -- "cred (private voter_id, weight)" --> Sponge
  Keccak -- "keccak (permutation in/out)" --> Sponge
  Poly -- "w1 (w1Encode limbs)" --> Sponge
  Sponge -- "sib_sign, sib_byte (squeeze block)" --> Sib
  Sib -- "c_coef (c)" --> Poly

  Ballot -. blind .-> Tmss -. blind .-> Keccak -. blind .-> Sponge -. blind .-> Sib -. blind .-> Poly -. blind .-> Ballot
```

The dotted `blind` ring is explained under Security. Everything that depends on the CSP key (the
matrix `A`, `t1`, `tr`) and on the policy is an AIR constant or a preprocessed column. Prover and
verifier derive it from the key and the policy, never from the proof. At L0 the setup depends only
on the policy, so it is built once per election and cached.

## Security

- Proof system. Plonky3 0.8.0 (`=0.8.0`): `p3-batch-stark` with `p3-lookup` LogUp, Goldilocks
  with its quadratic extension, AIR constraint degree at most 3 (the packed LogUp fraction
  constraints reach 4, within the quotient chunks of `log_blowup = 3`). The FRI parameters are
  chosen when the binary is built, not by a proof or a policy, so prover and verifier builds must
  use the same profile (see "FRI profiles").
- Zero knowledge. Hiding FRI PCS (two random codewords) and a hiding Merkle MMCS over BLAKE3
  with salted leaves. The Fiat-Shamir challenger is BLAKE3 as well. Proving salts and blinding
  come from OS entropy (`getrandom`, `crypto.getRandomValues` in the browser). Proving fails if
  entropy is missing; a fixed seed exists only in tests. Every table is at least 128 rows, which
  the hiding budget at 34 queries needs.
- Blind ring over the lookup terminals. A LogUp proof publishes each table's running sum, and
  that sum could leak the private values sent on a bus. Every table therefore sends a fresh random
  pair to the next table in a ring and receives one from the previous table. Each published sum
  is then uniformly random among sums that add to zero. Tests show the unmasked sum can be
  recomputed with the ring off and cannot with it on, for every table. The masks are uniform
  only while the LogUp combiner `β` lies outside the base field (it does except with probability
  about 2^-64): the prover replays the transcript and proves again with fresh randomness if it
  does not, and the verifier rejects such a proof (STATEMENT.md §BLIND).
- Soundness. Two numbers matter. The conjectured figure assumes the usual proximity-gap
  conjecture for Reed-Solomon codes and is what deployed STARKs quote; the proven figure rests
  only on list-decoding theorems and is much lower. Plonky3's security module computes both on the
  real batch (all six tables, LogUp fingerprint included), and a unit test fails below 100
  conjectured bits and below the profile's proven floor, at eight shapes up to 16 wardens, 6
  lanes and 8 fields. Results:

  | Profile | Conjectured bits | Proven bits |
  |---|---|---|
  | P16 (default) | 101.3 to 102.3 | about 60 (59.97 to 59.98) |
  | P8 (`fri-p8`) | 100.3 (100.28 to 100.33) | about 51 (50.95 to 50.98) |

- FRI profiles. P16 is the default: blow-up 16 (`log_blowup = 4`), 22 queries, a 16-bit proof
  of work on the queries (the prover grinds about 2^16 hashes) and a 2-bit proof of work on the
  batch combination. It is the default for its security margin: slightly higher conjectured
  security and a proven bound about 9 bits higher than P8, plus a third smaller proof (about
  1.5 MB instead of 2.2 MB). It costs about 1.6 times the prove time and about twice the WASM
  memory (about 1 GB from 12 wardens up). P8 (cargo feature `fri-p8`: blow-up 8, 34 queries, no
  proof of work) still meets the 100-bit conjectured target and suits low-end phones where
  browser speed or memory matters more. Prover and verifier must be built with the same profile;
  a proof from the other one is rejected by its version byte. Neither reaches 128 bits.
- Binding. The policy digest is a public value, so a proof is bound to one election's
  parameters. Everything else public comes from the package. `ctx` is recomputed by the verifier
  from the package, so a proof cannot reuse another package's nonce. The package digest is
  recomputed the same way, so a proof covers the whole package, ML-KEM ciphertexts included.
- Untrusted input. Proofs above 8 MiB are refused before decoding. Decoding is strict
  (version byte, exact framing), the validator never panics (it also catches unwinds), and
  library crates forbid `unsafe` and never `unwrap` untrusted bytes.
- No Poseidon. Nothing uses Poseidon or Poseidon2. Upstream `p3-goldilocks` 0.8.0 pulls in
  `p3-poseidon1/2` unconditionally, so it is vendored with only those files removed. A test fails
  if `poseidon` shows up in `Cargo.lock`, and another checks the vendored copy against the
  upstream crate.
- Tests per constraint. Every constraint group in `STATEMENT.md` has a negative test that builds
  a cheat, proves it and checks that verification fails. Each group also has a test that turns
  it off (for a bus, both of its ends) and shows the same cheat then verifies, so the negative
  test fails for the right reason. `crates/circuit/tests/statement_coverage.rs` fails if any
  group lacks either.

## Measured numbers

Measured on an AMD Ryzen 9 9950X3D desktop, one thread per proof, with 8 fields (2 lanes), from
`scripts/wasm-bench.sh ballot 3 <ν> <θ> 8` (Node 22, V8, simd128). "Cold" is the first call in a
fresh process and includes the per-election setup; "warm" is the mean of the next two calls.
Native is the same prover built for the host. Memory is the WASM linear memory after the last
call, which only grows, so it is the peak. Verification is measured natively only: the hub
verifies, the browser does not. The 15 s cold-prove and 2 GB limits are the browser budget; every
shape below is inside both.

| Profile | ν / θ | Native prove cold / warm | WASM prove cold / warm | WASM memory | Verify (hub) | Proof |
|---|---|---|---|---|---|---|
| P8 | 5 / 3 | 0.60 s / 0.59 s | 1.36 s / 1.20 s | 419 MB | 12 ms | 2.20 MB |
| P8 | 6 / 4 | 0.61 s / 0.59 s | 1.35 s / 1.20 s | 345 MB | 11 ms | 2.20 MB |
| P8 | 8 / 5 | 0.60 s / 0.59 s | 1.35 s / 1.20 s | 419 MB | 12 ms | 2.20 MB |
| P8 | 11 / 6 | 0.61 s / 0.59 s | 1.36 s / 1.20 s | 345 MB | 11 ms | 2.20 MB |
| P8 | 12 / 7 | 0.99 s / 0.97 s | 2.16 s / 1.95 s | 536 MB | 11 ms | 2.22 MB |
| P8 | 16 / 9 | 1.00 s / 0.97 s | 2.19 s / 1.98 s | 536 MB | 12 ms | 2.22 MB |
| P16 | 5 / 3 | 0.98 s / 0.95 s | 2.17 s / 1.93 s | 643 MB | 10 ms | 1.51 MB |
| P16 | 6 / 4 | 0.97 s / 0.95 s | 2.18 s / 1.93 s | 789 MB | 10 ms | 1.51 MB |
| P16 | 8 / 5 | 0.98 s / 0.95 s | 2.18 s / 1.93 s | 789 MB | 10 ms | 1.51 MB |
| P16 | 11 / 6 | 0.97 s / 0.95 s | 2.17 s / 1.94 s | 644 MB | 10 ms | 1.51 MB |
| P16 | 12 / 7 | 1.59 s / 1.55 s | 3.52 s / 3.17 s | 1022 MB | 10 ms | 1.53 MB |
| P16 | 16 / 9 | 1.58 s / 1.55 s | 3.55 s / 3.17 s | 1169 MB | 10 ms | 1.53 MB |

Verification also builds the per-election state once: 13 to 14 ms (P8) or 16 to 20 ms (P16).
Proof sizes vary by a few kilobytes between runs because of the hiding randomness; the WASM
memory varies by up to about 150 MB within a band.

The step from ν = 11 to ν = 12 is the Keccak table: it holds `10 + ν` permutations of 24 rows,
so it is 512 rows up to ν = 11 and 1024 rows from ν = 12 to ν = 16. Within each band the cost is
flat, and ν = 16 costs the same as ν = 12.

The end-to-end test (`crates/e2e/tests/full.rs`) uses 5 wardens, threshold 3, 8 fields and 24
voters: CSP issuance, a real hub and five warden nodes in one process, two revotes, and four
forged envelopes (another voter's proof, no proof, a credential from a foreign CSP, a voter
outside the census), all rejected at admission. It and the verified runs, like the node smoke
test, are ignored until the wardens package v4 lands: the pinned hub admits a package only if its
identity field is `voter_id(voter_pk)` and in the census, and a ballot v4 package carries the
handle there. `pinned_hub_refuses_ballot_v4_handles` checks that refusal, and that the hub's own
validator accepts the proofs, on a real cluster.

## Running it

You need Rust 1.99.1 (from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target),
and Node 22 for the WASM harness. The wardens crates are fetched from GitHub at the pinned rev.

```sh
cargo test --release --workspace        # every test; release is required for proving tests
cargo test --release -p e2e -- --nocapture   # the end-to-end run, with its timings
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
scripts/wasm-bench.sh ballot 3          # WASM and native timing, 3 runs
# full form: [FRI_PROFILE=p8] [WASM_BENCH_REPORT_ONLY=1] scripts/wasm-bench.sh ballot [runs] [nu] [theta] [n]
cargo test --release --workspace --features circuit/fri-p8    # the P8 profile
```

Debug builds prove slowly and their constraint checks panic instead of returning an error, so run
the tests in release. `scripts/wasm-bench.sh` needs the `wasm-bindgen` CLI at the version in
`Cargo.lock` (it prints the install command if it is missing). It fails if the cold WASM call
takes more than 15 s or the proof exceeds 8 MiB (`WASM_BENCH_REPORT_ONLY=1` reports instead), and
it prints the WASM memory. `FRI_PROFILE=p8` builds everything with the `fri-p8` feature (P16 is the default).

## Running a verified deployment

`crates/node` builds two binaries that run exactly like the stock `wardens-hub` and `warden` of
vocdoni-wardens (same flags, files and signals; see its README, "Running the hub and wardens by
hand"), with the proof systems of this repository always injected:

| Binary | Injected | Extra flags |
|---|---|---|
| `wardens-hub-verified` | `StarkValidator` for every election, `WardensTallyVerifier`, `WardensComplaintVerifier` | `--policy-dir`, `--policy-rescan-secs`, `--max-quarantine`, `--max-held-per-warden`, `--max-unproven-nacks`, `--silent-batches`, `--max-rejected-per-voter` and the verified timers: `--ready-deadline-secs`, `--max-tally-deadline-secs`, `--quarantine-timeout-secs`, `--nack-grace-secs`, `--reconnect-grace-secs`, `--progress-stall-secs` |
| `warden-verified` | its own `StarkValidator`, `WardensTallyProver`, `WardensComplaintProver`, `WardensComplaintVerifier` | `run`: `--policy-dir`, `--policy-rescan-secs`, `--complaint-threads`, `--progress-interval-secs`; `policy --file F` checks a signed policy file and prints what it commits to and its signer; `policy sign --key K --input P --out-dir D` signs one (organizer side) |

Build them on their own, so no test-only feature of the wardens crates is unified in, with the
same FRI profile as the voters' prover and every verifier:

```sh
cargo build --release --locked -p node --features parallel   # add fri-p8 for the P8 profile
```

The ballot policy, which carries the CSP public key, the ballot mode, the weight bound and the
election params, reaches the binaries as a file signed by the election's organizer: the ML-DSA-65
key whose public half is the `organizer_pk` of the params, the key that signs `CreateElection`.
For each election the organizer builds
`ballot::params::StarkElectionParams::new(params, csp.public_key(), mode, max_weight, Level::L0)`
after fixing the census and signs it, in Rust with `node::policy::write_policy(dir, &policy,
&organizer_key)` or with `warden-verified policy sign --key K --input P --out-dir D`, where `P`
holds `policy.encode()` (the bytes voters give the WASM prover) and `K` the organizer's 32-byte
ML-DSA seed as 64 hex digits. Either writes `<election id hex>.policy`:

| Bytes | Field |
|---|---|
| 1 | envelope version `0x01` |
| 4 | `len`, u32 little-endian, at most 8,192 |
| `len` | `policy.encode()` |
| 3,309 | ML-DSA-65 signature over `"vocdoni-wardens v1 stark-policy" \|\| 0x00 \|\| policy.encode()` (the wardens signing scheme with its own tag) |

The file goes into the policy directory of the hub and of every warden before `CreateElection`.
Each binary checks every file in its directory at startup, so resumed elections check ballots
from the first one, and again every `--policy-rescan-secs` (5 s). It registers a policy only if
the envelope has exactly that layout, the policy decodes strictly, its election id is
`compute_election_id(organizer_pk, organizer_nonce)` of its own params (so no other key can sign
a policy for that election), the signature verifies under that `organizer_pk`, the file name is the
election id, and no other policy is registered for the election. Equality with the election's
organizer-signed params is then checked on every ballot: the `StarkValidator` refuses a ballot
whose election params differ from the policy's. A refused, oversized or unreadable file is logged
once per content (per error for an unreadable one) and checked again when it changes.
Fail-closed: the hub admits no ballot of an election without a registered policy
(`InvalidProof`), a warden acks no verified batch without one, and a registered policy is never
replaced. Since the hub's validator covers every election, this hub serves ballot-STARK
elections only. Operators can still compare the output of `warden-verified policy --file F`
(election id, policy digest, organizer key digest, committee shape, CSP key digest) with what
the organizer publishes.

An example with three wardens on one machine (`ν = 3`, `θ = 2`):

```sh
D=~/.cache/vocdoni-wardens-stark/demo; mkdir -p $D
for i in 1 2 3; do target/release/warden-verified keygen --data-dir $D/w$i; done \
  | awk '{print $1" warden-"NR}' > $D/trusted.txt     # `<slh_pk hex> <name>` per line
cp $D/trusted.txt $D/registry.txt                     # the hub registry, same format

target/release/wardens-hub-verified --listen 127.0.0.1:8700 --data-dir $D/hub \
  --registry $D/registry.txt --policy-dir $D/hub/policies \
  --ready-deadline-secs 1800 --tally-deadline-secs 3600 &
for i in 1 2 3; do
  target/release/warden-verified run --data-dir $D/w$i --hub http://127.0.0.1:8700 \
    --trusted $D/trusted.txt --policy-dir $D/w$i/policies --complaint-threads 4 &
done
# per election, before CreateElection: install the organizer-signed policy file everywhere
for d in $D/hub/policies $D/w1/policies $D/w2/policies $D/w3/policies; do
  cp <election id hex>.policy $d/
done
```

Elections are then created, voted and verified through `wardens-sdk` as in
`crates/node/tests/smoke.rs`, which starts the hub and three wardens from these entry points
(parsed from command lines) and runs one verified election with a bad-ciphertext voter rejected
at admission. Size a warden for the tally proof (about 12 GB per concurrent 680-ballot chunk at
P16, 6 GB at P8) and for `complaint_threads` × 0.6 GB of complaint proofs, and set
`ready_deadline` from the residual bound under [Proven complaints](#proven-complaints).

## Known limits and follow-ups

- Proof size. A proof is 1.5 to 2.2 MB, depending on the profile. Each FRI query opens a full row
  of every table, so size follows total width and query count. The hub stores and checks every
  proof, so this costs bandwidth and disk, not correctness.
- Keccak slots. T_keccak has room for 21 permutations up to ν = 11 and 42 from ν = 12; ν = 16
  uses 26. ν = 12 is where the table steps up (see Measured numbers).
- Lanes. Package v3 gives each warden one squeeze block, six mask fields. Seven or eight lanes
  would need a second block, which T_tmss does not prove (a squeeze row chained to the first),
  so such policies are refused.
- Open census. Voters must get credentials before the election is created. An open census,
  where CSP voters are not known in advance and the STARK alone admits them, is not built.
- Every-warden verification. Only verified elections have the wardens check proofs (see
  [Verified tally (PoC)](#verified-tally-poc)); in a plain election only the hub does.
- Browser page. The WASM prover runs and is timed in Node (V8). There is no browser page or
  web worker wrapper yet, and the package itself is still built natively; building it in WASM is
  a follow-up.
- SampleInBall exhaustion. The proof fixes SampleInBall to one SHAKE256 squeeze block. A
  signature that needs a second block (probability about 2^-140) cannot be proved, and the prover
  returns `ProveError::Exhausted`. The fix is for the CSP to sign the credential again (ML-DSA
  signing is randomized, so the new signature has a new challenge). Nothing does this
  automatically yet.
- Policy distribution. The policy reaches the hub, the wardens and the voters out of band as an
  organizer-signed file in each policy directory; the wardens' `ElectionParams` does not carry it,
  and there is no CLI to build one (the organizer uses the Rust API; `policy sign` only signs). The
  organizer can sign two policies for one election, and each binary keeps the first it loads, so
  binaries that load different ones disagree on ballots (fail-closed, not silent). A policy cannot
  be revoked without restarting the binary with the file removed.
- Production binaries. `wardens-hub-verified` serves ballot-STARK elections only. The binaries
  mirror the stock flags rather than share their code (the stock CLI is private to its binary),
  so a new stock flag has to be added here too. Built together with the e2e tests, the wardens
  crates carry their `test-hooks` code (inert by default); release builds use `-p node`.
- Residual complaints. A residual larger than the same ν − r + 1 wardens can prove by
  `ready_deadline` still fails the election ([Proven complaints](#proven-complaints)); all but the
  offline case need only voters, sent in the last minutes or under sustained load. The hub path of
  one complaint is about 70 ms end to end; its throughput under parallel uploads is not measured.
- Liveness under a lying warden. A lying NACK holds an honest package for at least
  `quarantine_timeout` (2 min, longer after backoff), and the close waits for held packages up to
  `tally_deadline` from the close request or the scheduled end; one still held then stays out of
  the tally. A silent connected warden costs at
  most `silent_batches` × `nack_grace` (30 s) per silent spell; a warden that lowers its progress
  slowly can keep the freeze waiting until `ready_deadline`.
