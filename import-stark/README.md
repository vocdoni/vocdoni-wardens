# vocdoni-wardens-stark

A zero-knowledge STARK for one ballot of vocdoni-wardens, the masked Shamir voting protocol. The
voter proves, in WASM or natively, that the ballot package is well formed for its census weight.
The hub checks the proof before it admits the ballot, and every warden before it acks it. The
proof reveals nothing about the vote beyond what the package and the public weight already show.

The proof is a Plonky3 0.8.0 batch STARK over Goldilocks: three tables linked by LogUp buses,
with hiding FRI and BLAKE3 Merkle trees. There is no Poseidon anywhere in the build.

## What the proof shows

A voter sends the hub a package: for every warden `i`, masked shares `e_i` and a commitment
`h_i`, plus an ML-KEM ciphertext that carries the warden's key `K_i`. The proof shows the
following about that package, with everything secret kept private (the votes, the Shamir
polynomials and the keys `K_i`).

1. The ballot follows the election's rules (the DAVINCI ballot modes). There are `n` fields,
   each value in `[min_value, max_value]`, values unique if the mode asks for it, and a cost
   `Σ v^e` within `[min_value_sum, limit]`. The limit is the voter's weight when
   `cost_from_weight` is set, `max_value_sum` otherwise. The weight is the voter's census
   weight, a public input that the verifier supplies and checks to be in `[1, max_weight]`.
2. The values are packed correctly. The `n` values, or `weight·v` when the election is
   weighted, go into a few field elements ("lanes"), `k` slots of `B` bits each (see
   [Packing](#packing)).
3. The package is a correct masked Shamir sharing of those lanes. For each lane there is a
   polynomial `f` of degree below the threshold `θ`, with `f(0)` the lane, and warden `i` gets the
   share `s_i = f(i)`. Warden `i` has one SHAKE256 stream (package v3), keyed with `K_i` and bound
   to the ballot through `ctx`: its first 32 bytes are the commitment `h_i` and the next 16-byte
   chunks the masks, so `e_i = s_i + mask_i`. `h_i` binds `K_i` only, not the shares. Each warden's
   stream is one Keccak permutation in the STARK. `ctx` is `BLAKE3(eid || voter_id || nonce)`
   under the wardens `ballot-ctx` tag; the verifier computes it from the package, and the proof
   never contains it as a free value.

Together these are the seven checks of the masked-shares paper: the vote range comes from the
ballot mode, the degree bound and the shares from item 3, the masks and their origin from the
public `e_i` and `h_i`, and freshness from `eid`, `voter_id` and `nonce`, which go into `ctx` and so into every hash.
A voter who shifts the shares by `δ_i = g(i)` (the attack that moves the tally) fails item 3.

The public inputs are the policy digest, `eid`, `voter_id`, `nonce`, `ctx`, the package digest
(the wardens `pkg_digest` of the whole package, ciphertexts included), every `e_i`, every `h_i`
and the voter's census weight. The verifier rebuilds them from the package, the census and its own
copy of the policy. It never reads them from the proof.

Who may vote, and with what weight, is not in the proof. The organizer's census lists
`(voter_id, weight)` and is fixed by the signed params; `voter_id` is the hash of the voter's
ML-DSA key, and every package travels with that key and the voter's signature over the package
digest. The hub at admission, every warden before it acks a batch and any auditor on the log check
the same three things (wardens `admission::check_eligibility`): the key hashes to the package's
`voter_id`, that id is in the census, and the signature verifies. Only then is the proof checked,
with that entry's weight.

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
its proof, which the hub and every warden check before they admit or ack it. The hub keeps every
ballot proof and serves it with the log, so a voter or auditor can check them again
([Verified tally (PoC)](#verified-tally-poc)).

The ciphertexts are still bound to the proof, through the package digest in the public inputs.
No constraint reads that digest; the Fiat-Shamir transcript binds it. A relay that changes or swaps
a ciphertext therefore gets the proof rejected and cannot have an honest ballot excluded at the
tally, even without the voter's signature over the package.

`crates/circuit/STATEMENT.md` is the exact statement: every table, column and constraint group
with its ID, and why each group is sound.

## Parameters and limits

The policy (`ballot::params::StarkElectionParams`) holds the wardens election parameters, the
ballot mode and `max_weight`. The organizer-signed params carry its rules as `ballot_rules`
([Ballot rules](#ballot-rules)). `validate` refuses anything outside these bounds:

- `n` (number of fields): 1 to 8.
- Cost exponent `e`: 1, 2 or 3.
- `max_value < 2^20` and `min_value ≤ max_value`.
- `n · max_value^e`, `max_value_sum` and `min_value_sum` are all below `2^62`. Every value, cost
  and comparison in the proof is then an exact integer, with no wrap-around modulo `p`.
- `max_value_sum ≥ 1` unless the cost limit is the weight. A zero never turns the limit off.
- `weighted` and `cost_from_weight` cannot both be set.
- `1 ≤ max_weight ≤ 2^32 − 1`. Up to 16 wardens, threshold `θ ≤ ν`.
- Census up to 364,480 (`MAX_TALLY_CENSUS`), what the tally proof can always carry
  ([Tally capacity](#tally-capacity)); the wardens protocol alone allows 1,000,000.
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

Worked example (the e2e election): 8 fields, values 0 to 3, weighted, `max_weight = 10`, 12 voters.
`S_max = 3 · 10 = 30`, `T_max = 12 · 30 = 360`, so `B = 9`, `k = 7`, `L = 2`. A voter of weight 7
voting `[1, 2, 0, 3, 1, 0, 2, 3]` has `t = [7, 14, 0, 21, 7, 0, 14, 21]`, so
`lane_0 = 7 + 14·2^9 + 0·2^18 + 21·2^27 + 7·2^36 + 0·2^45 + 14·2^54` and `lane_1 = 21`. The
decoder splits each lane tally back into 9-bit slots.

### Ballot rules

The wardens `ElectionParams` carry `ballot_rules`, a digest the wardens crates treat as opaque.
Here it is `ballot::params::ballot_rules(mode, max_weight, census_size)`:

```
ballot_rules = BLAKE3 derive_key("vocdoni-wardens-stark v1 ballot rules",
    0x01 || 0x16 0x54 0x64 || n || min_value, max_value, max_value_sum, min_value_sum,
    max_weight (u64 LE) || e || flags || B || k || L)
```

`0x16 0x54 0x64` are the version bytes of the ballot, tally and complaint proofs (each crate
asserts its own at compile time), so the digest also names the statements and the FRI profile
the election needs. `flags` packs `unique_values`, `cost_from_weight` and `weighted` in bits 0
to 2; `B`, `k` and `L` are the [packing](#packing). The params themselves are not in the digest,
which they carry. The organizer signs it with the rest of the params in `CreateElection`, so an
election has one set of rules: a policy whose rules hash to anything else fails `validate`
(`PolicyError::BallotRules`), and `StarkValidator` refuses every ballot of params whose
`ballot_rules` is not its registered policy's.

### Census and election setup order

The census is a registration census of `(voter_id, weight)` entries, sorted by voter id, and the
only source of eligibility and weights. `census_root` in the organizer-signed params commits to
it, weights included, so it cannot change once the election exists. The organizer builds it before
the election (the `csp` crate of vocdoni-wardens is one way to enrol voters); the hub serves it,
and every warden and auditor checks it against `census_root` before using it. A voter gets its
weight from the organizer or from the census list.

The order is: compute the election ID, collect the voter IDs and weights, fix the census, put
`ballot_rules(mode, max_weight, census_size)` and the wardens shape (`packing::wardens_shape`)
into the params, build the policy and check the census against it with
`StarkElectionParams::check_census`, register the policy with the hub's and every warden's
`StarkValidator`, then create the election. `check_census` refuses a census the params do not
commit to, a weight above `max_weight` (no proof can carry it, so that voter could never vote)
and, as the wardens do, any weight but 1 in an unverified election. A voter enrolled after the census was fixed is refused as
not in the census. With the production binaries, registering means installing the policy file
([Running a verified deployment](#running-a-verified-deployment)).

### Trust model: who verifies proofs

Every election here is verified: the hub and every warden run `circuit::validator::StarkValidator`
with the census weight of the package's voter, and admit or ack a package only with a valid proof
for that weight (see [Verified tally (PoC)](#verified-tally-poc)). The voter SDK
(`circuit::voter::build_ballot`) verifies its own proof before it returns the envelope, because
one bad envelope makes the hub reject its whole batch.

## Verified tally (PoC)

A voter can check that its ballot was counted without trusting the hub. The election's params
carry `FLAG_VERIFIED` (vocdoni-wardens README, "Verified mode" and "Verified tally"), and the
policy is registered with that flag, so it is part of the circuit's params digest. Then:

- The hub and every warden run their own `StarkValidator`. A warden acks custody of a batch only
  after every package in it passes the eligibility check and its ballot proof verifies, for the
  voter's census weight, against the package it stores.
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
counted ballot passed the STARK at each warden that acked it. The SDK checks the eligibility of
every logged package from the log (voter keys and signatures, about 5 KB per ballot) and the
census, always. Given a `StarkValidator`, it also fetches every logged package's ballot proof and
verifies it with the census weight, so ballot validity need not rest on the wardens
(`fetch_verified_election_data(.., true)` and `Some(&validator)`).

What stays trusted:

- Liveness. The hub can stall or drop a ballot before custody (the voter then has no custody
  certificate and resubmits). The freeze needs r Ready messages and r acks, so ν − r wardens may
  be down at the close (ν = 5, θ = 3: one). Voters can fail the election only with more
  residual bad packages than the targeted wardens can prove before `tally_deadline`
  ([Proven complaints](#proven-complaints)).
- Eligibility. The organizer's census decides who may vote and with what weight. It is public and
  fixed by the signed params, so anyone can check it, but no second party confirms it: how the
  organizer enrolled the voters (a CSP, for example) is not checked at vote time.
- A late option on a bad ballot. A voter that sends a bad ciphertext on purpose, with the warden
  it targets (which can leave its complaint out) or with the hub (which picks the Ready messages
  in the freeze), decides after the close whether that one package counts.
- Complaint soundness and seed choice. A false complaint would censor one ballot, so exclusions
  rest on the complaint proof's soundness (about 100 bits conjectured, about 60 proven; see
  [Security](#security)). The complaint proves that the warden's key is ML-KEM KeyGen of its
  seed `d`, so the decryption failure bound of an honestly generated key, 2^-164.8 per honest
  ciphertext, holds for every warden; nothing proves that the seed itself was drawn at random.
- Privacy. Fewer than θ wardens learn nothing about a vote; θ colluding wardens can open any
  ballot. The tally and complaint proofs are zero knowledge and reveal no share, key or subtotal.

What it does not trust: wardens for exclusions. A package is rejected or excluded only with a
valid complaint, which an honest package does not have, so no set of wardens can keep it out (a
lying NACK delays it, and keeps it out only if re-admission is still behind when the close
runs), and a voter who sends
bad ciphertexts only gets its own ballot out. `NotCounted(Excluded)` and a `Rejected` status rest
on a complaint proof the voter checks itself (`verify_ballot_counted`, `verify_rejection`).

Tally proof cost (`crates/tally-poc/README.md`, one 680-ballot chunk, the protocol's unit):

| Profile | Prove, 1 thread / 32 threads | Verify | Proof | Peak RSS |
|---|---|---|---|---|
| P16 | 21.45 s / 4.03 s | 77 ms | 0.76 MB | 11.9 GB |

Cost is linear in the counted ballots, and each warden proves its own sum. A verifier pays the
verify column once per chunk and warden.

#### Tally capacity

A warden's tally proof travels as one message, which the wardens protocol caps at 512 MiB
(`MAX_TALLY_PROOF_BYTES`). Its chunk proofs are at most 1,000,000 bytes each
(`MAX_CHUNK_PROOF_BYTES`, enforced by prover and verifier) plus at most 64 bytes of framing, and
the proof adds at most 16 bytes around them, so 536 chunks always fit and 537 may not. A warden
counts at most one package per census voter, so a census of at most 536 × 680 = 364,480 voters
(`ballot::params::MAX_TALLY_CENSUS`) always gives a tally proof under the cap. `validate` refuses
a larger census (`PolicyError::TallyCapacity`) when the organizer builds the policy and when a
binary loads it, before any ballot. The chunk cap is the largest honest chunk proof measured,
761,933 bytes (L = 6, a full chunk, first, middle, last and single shapes, three runs each),
plus about 25 %, rounded up; `worst_chunk_proof_fits_the_cap` fails if a worst-shape proof
leaves less than 25 % of it. At the cap a warden proves 536 chunks: about 3.2 CPU-hours (36 min
on 32 threads) and, at the measured 0.76 MB per chunk, 0.41 GB of proof. A million ballots
(1,471 chunks, about 1.12 GB) would not fit.

Size `tally_deadline` (hub, from the close) for the slowest warden: at least `ready_deadline`
plus ⌈census / 680⌉ chunks × its chunk time, plus a margin of about 50 %. The chunk time is
the measured wall time at the warden's thread count, 21.45 s on one thread and 4.03 s on 32;
one-thread CPU time × chunks / threads is only a lower bound, since 32 threads give a 5.3 times
speed-up, not 32. At the census cap (536 chunks) that is 30 min + 36 min × 1.5 ≈ 1.4 h with 32
threads and 30 min + 3.2 h × 1.5 ≈ 5.3 h with one, both above the default 1 h, which covers
about 200,000 voters at 32 threads and 37,000 at one. The organizer can extend the deadline up
to `max_tally_deadline` (24 h); nothing checks the setting against the wardens' hardware.

The test is `crates/e2e/tests/verified.rs`: ν = 5, θ = 3, 12 weighted voters in three batches
with two revotes, every warden with its own `StarkValidator` and the real tally and complaint
provers. Five forged envelopes are refused at admission first: another voter's proof, no proof,
a valid proof for a weight other than the census weight, a voter outside the census and a bad
voter signature. It then checks a freeze with all five Ready messages and four acks, the proven
sums (the tally finishes on the θ-th, with any that arrived with it), `verify_verified_election`,
`Counted` for every voter's last receipt, `NotCounted(Superseded)` for the two overwritten ones
and `NotFound` for a random digest, each with the SDK's ballot audit, which a mirror's altered
ballot proof fails. Three more runs show
a warden that signs its sum plus one with the proof of its true sum, and one that replays another
warden's proof, rejected by the hub with the tally still verified; a hub that alters `e` in a
custody offer; and a hub that replays a voter's earlier package, with its valid proof, next to the
re-vote. The last two get no custody (`InsufficientCustody`). A `cost_from_weight` run with census
weights 1 and 3 shows that each voter's cost limit is its census weight: a weight-1 voter's
ballot of cost 3, validly proved for weight 3, is refused at admission (`InvalidProof`), and the
others are counted. The complaint runs are under [Proven complaints](#proven-complaints); the ten
take about 51 s together on two test threads (32 cores, 3.3 GB peak RSS).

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

Two voters sending bad ciphertexts to disjoint sets of ν − θ wardens cannot fail the election:
one valid complaint rejects a package, and every warden that cannot open it can prove one, so every
warden can open every logged package unless it missed that package's admission. A lying warden
gains nothing: its complaint over an honest package does not verify, and the hub refuses it for the
rest of the election.

The residual is what reaches the close: every bad final package logged without its targeted
warden's proof. That is a package logged while the warden was offline at its admission (it proves
it after catching up, and its Ready lists it for exclusion at the freeze), one it NACKed when its
NACKs no longer held (beyond `max_held_per_warden`, after `max_unproven_nacks` strikes, or later
than `nack_grace`), and one re-admitted after `quarantine_timeout` because its proving was behind
(more than about 530 bad packages aimed at it within one `quarantine_timeout` with 4 proving
slots). Bad packages sent while every warden is online and keeping up cost the close nothing.

With r complete Ready messages the hub freezes at `ready_deadline` (default 30 min after the
close) at the latest, leaving out the Ready of a warden still proving; with fewer it keeps
waiting, until `tally_deadline` (default 1 h after the close). So the election fails only if, for
each of ν − r + 1 targeted wardens, its residual exceeds what it proves before `tally_deadline`,
less the time the freeze acks and the tally proofs need, and only while q of the other wardens can
still ack those packages at admission (vocdoni-wardens README, "Sizing"). A warden proves about
`proving_slots` / 0.9 complaints a second while no tally proof holds its budget: in 30 minutes
about 4 × 1800 / 0.9 ≈ 8,000 packages with 4 slots and 64,000 with 32. Each bad package needs its
own census entry, the voter's signature and a valid ballot proof, and names its `voter_id`
publicly.

Five runs in `crates/e2e/tests/verified.rs` use the real ballot, complaint and tally proofs at
ν = 5, θ = 3:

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
| `crates/ballot` | No Plonky3. Ballot modes and their native check, policy, its digest and its census check, packing and the tally decoder, public-value layout, witness encoding, and the native references: `shake_ref` (the per-warden SHAKE256 stream permutation that gives `h_i` and the masks), `keccak_ref`, and `rq_ref` (evaluation at the roots of `X^256 + 1`, for the complaint's ring identities). |
| `crates/circuit` | The tables, the statement, the prover and verifier (`ElectionCircuit`), the proof wire format, the hub's and wardens' `StarkValidator` and the voter's `build_ballot`. `STATEMENT.md` documents the AIR. |
| `crates/wasm` | The wasm-bindgen entry `prove(policy, package, witness, weight)`, its timed variant, and the timing harness (`run.mjs`, examples `fixture`, `native`, `verify`). |
| `crates/tally-poc` | The warden tally proof: one chunk proves that warden `i`'s shares of `n` counted ballots move a committed subtotal forward, chained into one proof per warden; `tally_poc::wardens` implements the wardens `TallyProver` and `TallyVerifier` with it. `README.md` has the statement and the numbers. |
| `crates/complaint` | Proven complaints: a zero-knowledge proof that warden `i`'s ML-KEM-768 decapsulation of a package's ciphertext does not reproduce its `h_i`, revealing nothing else, with the native ML-KEM reference and its ml-kem 0.3.4 differentials. `complaint::wardens` implements the wardens `ComplaintProver` and `ComplaintVerifier` with it. `README.md` has the relation, the constraints and the numbers. |
| `crates/node` | The production binaries `wardens-hub-verified` and `warden-verified`: the stock wardens daemons with the `StarkValidator`, the tally proof and the complaint proof always injected, and election policies loaded from a directory ([Running a verified deployment](#running-a-verified-deployment)). |
| `crates/e2e` | The end-to-end tests (`verified.rs`): a weighted census, a real hub and five warden nodes in one process, forged envelopes, the verified tally with proven complaints and voter receipts. |
| `vendor/p3-goldilocks` | `p3-goldilocks` 0.8.0 with only the Poseidon files removed (`UPSTREAM.md`, checked by `scripts/check-vendor.sh`). |

The vocdoni-wardens crates come in as git dependencies of
[vocdoni-wardens](https://github.com/vocdoni/vocdoni-wardens) pinned by `rev` in the root
`Cargo.toml`: package version 3, where one SHAKE256 stream per warden gives its masks and `h_i`;
params version 3, whose census carries the weights and which signs `ballot_rules`; protocol
version 4, where batches carry the voters' keys and signatures, every warden checks eligibility
and a warden accepts a close only with the organizer's signature or from `end`; verified mode,
the freeze certificate, the tally and complaint proof hooks, the Ready quorum freeze, a tally
that finishes on the θ-th proven sum, replay refusal, admission-time NACKs, quarantine,
complaints, NACK strikes, fair re-admission with backoff, the close that waits for held packages
and one proving budget per warden; hub schema 8, warden schema 7. To work on both repos at once,
add a `[patch."https://github.com/vocdoni/vocdoni-wardens"]` section that points each wardens
crate at a local checkout with `path = "../vocdoni-wardens/crates/…"`.

The proof has three tables. Each one does one job and passes values to the others over LogUp
buses with tagged tuples:

| Table | Rows | Job |
|---|---|---|
| T_ballot | 128 | Ballot-mode rules, packing |
| T_tmss | 128 | Shamir evaluation, the SHAKE256 stream block of each warden (`h_i` and masks), the public weight |
| T_keccak | 128, 256 or 512 | `ν` Keccak-f permutations (upstream `KeccakAir`, unmodified) |

```mermaid
flowchart LR
  Ballot["T_ballot<br/>mode rules, packing"]
  Tmss["T_tmss<br/>Shamir, stream blocks, public weight"]
  Keccak["T_keccak<br/>Keccak-f"]

  Ballot -- "ballot_out (weight, lanes)" --> Tmss
  Keccak -- "keccak (permutation in/out)" --> Tmss

  Ballot -. blind .-> Tmss -. blind .-> Keccak -. blind .-> Ballot
```

The dotted `blind` ring is explained under Security. Everything that depends on the policy is an
AIR constant or a preprocessed column. Prover and verifier derive it from the policy, never from
the proof, so the setup is built once per election and cached.

## Security

- Proof system. Plonky3 0.8.0 (`=0.8.0`): `p3-batch-stark` with `p3-lookup` LogUp, Goldilocks
  with its quadratic extension, AIR constraint degree at most 3 (the packed LogUp fraction
  constraints reach 4, within the quotient chunks of `log_blowup = 4`). The FRI parameters are
  fixed in the code (see "FRI profile"), not chosen by a proof or a policy.
- Zero knowledge. Hiding FRI PCS (two random codewords) and a hiding Merkle MMCS over BLAKE3
  with salted leaves. The Fiat-Shamir challenger is BLAKE3 as well. Proving salts and blinding
  come from OS entropy (`getrandom`, `crypto.getRandomValues` in the browser). Proving fails if
  entropy is missing; a fixed seed exists only in tests. Every table is at least 128 rows, more
  than the hiding budget at 22 queries needs (52).
- Blind ring over the lookup terminals. A LogUp proof publishes each table's running sum, and
  that sum could leak the private values sent on a bus. Every table therefore sends a fresh random
  pair to the next table in a ring and receives one from the previous table. Each published sum
  is then uniformly random among sums that add to zero. Tests show the unmasked sum can be
  recomputed with the ring off and cannot with it on, for every table. The masks are uniform
  only while the LogUp combiner `β` lies outside the base field (it does except with probability
  about 2^-64): the prover replays the transcript and proves again with fresh randomness if it
  does not, and the verifier rejects such a proof (STATEMENT.md §BLIND).
- Soundness. Two numbers matter. The conjectured figure assumes the proximity-gap conjecture
  for Reed-Solomon codes and is what deployed STARKs quote; the proven figure rests only on
  published list-decoding theorems and is much lower. Both count the proof-of-work grinding bits.
  Plonky3's security module computes both on the real batch (all three tables, LogUp fingerprint
  included), and a unit test fails below 100 conjectured bits and below 59 proven bits, at nine
  shapes up to 16 wardens, 6 lanes and 8 fields: 102.7 conjectured and about 60 proven (59.88 to
  59.97).
- FRI profile. One profile, P16: blow-up 16 (`log_blowup = 4`), 22 queries, a 16-bit proof of
  work on the queries (the prover grinds about 2^16 hashes) and a 2-bit proof of work on the
  batch combination. The tally and complaint proofs use it with their own batch proof of work.
  Its WASM memory reaches 733 MiB from 11 wardens up. It does not reach 128 bits.
- Conjectured, not proven, 100 bits. The ballot, tally and complaint proofs have 102.7, 100.39
  and 101.47 conjectured bits and about 60 proven. Soundness at 100 bits, and with it the tally
  and every exclusion, rests on the conjecture.
- No quantified quantum security. The primitives are post-quantum (hash-based STARKs over BLAKE3,
  ML-KEM-768, ML-DSA-65, SLH-DSA, SHAKE256), but no bound here covers the system against a
  quantum adversary: the bit figures are classical, the STARKs have no quantum-random-oracle
  analysis, and a 256-bit hash gives about 2^85 generic quantum collision queries.
- Binding. The policy digest is a public value, so a proof is bound to one election's
  parameters, and those params carry the signed `ballot_rules`. The weight is a public value from
  the census: a constraint ties it to the weight the ballot is packed and limited with, and the
  verifier refuses one outside `[1, max_weight]`, so a proof made for another weight fails.
  Everything else public comes from the package. `ctx` is recomputed by the verifier from the
  package, so a proof cannot reuse another package's nonce. The package digest is recomputed the
  same way, so a proof covers the whole package, ML-KEM ciphertexts included.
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
call, which only grows, so it is the peak. Verification is measured natively only: the hub and
the wardens verify, the browser does not. The 15 s cold-prove and 2 GB limits are the browser
budget; every shape below is inside both.

| Profile | ν / θ | Native prove cold / warm | WASM prove cold / warm | WASM memory | Verify (hub) | Proof |
|---|---|---|---|---|---|---|
| P16 | 5 / 3 | 0.18 s / 0.17 s | 0.41 s / 0.35 s | 203 MiB | 5.6 ms | 0.78 MB |
| P16 | 6 / 4 | 0.33 s / 0.31 s | 0.72 s / 0.62 s | 382 MiB | 5.7 ms | 0.79 MB |
| P16 | 8 / 5 | 0.32 s / 0.31 s | 0.73 s / 0.63 s | 217 MiB | 5.6 ms | 0.79 MB |
| P16 | 11 / 6 | 0.63 s / 0.61 s | 1.37 s / 1.21 s | 733 MiB | 5.7 ms | 0.80 MB |
| P16 | 12 / 7 | 0.62 s / 0.60 s | 1.38 s / 1.21 s | 733 MiB | 5.7 ms | 0.80 MB |
| P16 | 16 / 9 | 0.62 s / 0.61 s | 1.36 s / 1.22 s | 733 MiB | 5.7 ms | 0.81 MB |

Memory is in MiB, proof sizes in MB (10^6 bytes). Verification also builds the per-election
state once: 6 to 8 ms. Proof sizes vary by a few kilobytes between runs
because of the hiding randomness; the WASM memory varies by up to about 170 MiB within a band.

The steps are the Keccak table: it holds `ν` permutations of 24 rows, so it is 128 rows up to
ν = 5, 256 rows from ν = 6 to 10 and 512 rows from ν = 11 to 16. Within each band the cost is
flat, and ν = 16 costs the same as ν = 11.

## Running it

You need Rust 1.99.1 (from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target),
and Node 22 for the WASM harness. The wardens crates are fetched from GitHub at the pinned rev.

```sh
cargo test --release --workspace        # every test; release is required for proving tests
cargo test --release -p e2e -- --nocapture   # the end-to-end run, with its timings
cargo test --release --workspace -- --ignored --test-threads=1 worst_chunk_proof_fits_the_cap   # 12 GB
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
scripts/wasm-bench.sh ballot 3          # WASM and native timing, 3 runs
# full form: [WASM_BENCH_REPORT_ONLY=1] scripts/wasm-bench.sh ballot [runs] [nu] [theta] [n]
```

Debug builds prove slowly and their constraint checks panic instead of returning an error, so run
the tests in release. `scripts/wasm-bench.sh` needs the `wasm-bindgen` CLI at the version in
`Cargo.lock` (it prints the install command if it is missing). It fails if the cold WASM call
takes more than 15 s or the proof exceeds 8 MiB (`WASM_BENCH_REPORT_ONLY=1` reports instead), and
it prints the WASM memory.

## Running a verified deployment

`crates/node` builds two binaries that run exactly like the stock `wardens-hub` and `warden` of
vocdoni-wardens (same flags, files and signals; see its README, "Running the hub and wardens by
hand"), with the proof systems of this repository always injected:

| Binary | Injected | Extra flags |
|---|---|---|
| `wardens-hub-verified` | `StarkValidator` for every election, `WardensTallyVerifier`, `WardensComplaintVerifier` | `--policy-dir`, `--policy-rescan-secs`, `--max-quarantine`, `--max-held-per-warden`, `--max-unproven-nacks`, `--silent-batches`, `--max-rejected-per-voter` and the verified timers: `--ready-deadline-secs`, `--max-tally-deadline-secs`, `--quarantine-timeout-secs`, `--nack-grace-secs`, `--reconnect-grace-secs`, `--progress-stall-secs` |
| `warden-verified` | its own `StarkValidator`, `WardensTallyProver`, `WardensComplaintProver`, `WardensComplaintVerifier` | `run`: `--policy-dir`, `--policy-rescan-secs`, `--proving-slots`, `--max-tally-deadline-secs`, `--progress-interval-secs`; `policy --file F` checks a policy file and prints what it commits to, its ballot rules digest included |

Build them on their own, so no test-only feature of the wardens crates is unified in:

```sh
cargo build --release --locked -p node --features parallel
```

The ballot policy, which carries the ballot mode, the weight bound and the election params,
reaches the binaries as an unsigned file, `<election id hex>.policy`, holding `policy.encode()`
(the bytes voters give the WASM prover, at most 8,192). For each election the organizer puts
`ballot_rules` into the params ([Ballot rules](#ballot-rules)), builds
`ballot::params::StarkElectionParams::new(params, mode, max_weight)`, checks the census with
`policy.check_census(&census)` and writes the file, in Rust with
`node::policy::write_policy(dir, &policy)`. Nobody signs the file: the organizer's signature over
the params covers its rules through `ballot_rules`.

The file goes into the policy directory of the hub and of every warden before `CreateElection`.
Each binary checks every file in its directory at startup, so resumed elections check ballots
from the first one, and again every `--policy-rescan-secs` (5 s). It registers a policy only if
the policy decodes strictly (which includes its params' `ballot_rules` being the digest of its
rules), its election id is `compute_election_id(organizer_pk, organizer_nonce)` of its own params,
the file name is the election id, and no other policy is registered for the election. Equality
with the election's organizer-signed params is then checked on every ballot: the `StarkValidator`
refuses a ballot whose election params, `ballot_rules` first, differ from the policy's. A
refused, oversized or unreadable file is logged once per content (per error for an unreadable
one) and checked again when it changes. Fail-closed: the hub admits no ballot of an election
without a registered policy (`InvalidProof`), a warden acks no verified batch without one, and a
registered policy is never replaced. Both binaries refuse the policy of an election without
`FLAG_VERIFIED` or above the [tally capacity](#tally-capacity). The hub creates, and a warden
keys, only an election its `StarkValidator` serves (`BallotValidator::serves`): its policy is
registered, it is verified, and its signed params are the policy's, `ballot_rules` included.
Anything else gets `InvalidParams` at `CreateElection` or at the key ceremony, before any key
exists, so these binaries serve verified ballot-STARK elections only. `warden-verified policy --file F` prints the election id, the
ballot rules digest (to compare with the signed params), the policy digest, the organizer key
digest, the committee shape, the mode and the weight bound.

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
    --trusted $D/trusted.txt --policy-dir $D/w$i/policies --proving-slots 4 &
done
# per election, before CreateElection: install the organizer's policy file everywhere
for d in $D/hub/policies $D/w1/policies $D/w2/policies $D/w3/policies; do
  cp <election id hex>.policy $d/
done
```

Elections are then created, voted and verified through `wardens-sdk` as in
`crates/node/tests/smoke.rs`, which starts the hub and three wardens from these entry points
(parsed from command lines) and runs one verified election with a bad-ciphertext voter rejected
at admission. A warden's complaint and tally proofs, of every election it serves, share one
budget of `--proving-slots` (default: one per core while each gets 0.6 GiB free): a complaint
proof takes one slot (about 0.6 GB) and a tally proof 20 (`TALLY_PROOF_WEIGHT`, a 680-ballot
chunk needs about 12 GB), or all of them on a smaller machine. Set `tally_deadline` from the
residual bound under [Proven complaints](#proven-complaints).

## Known limits and follow-ups

- Proof size. A proof is about 0.8 MB. Each FRI query opens a full row
  of every table, so size follows total width and query count. The hub stores and checks every
  proof, so this costs bandwidth and disk, not correctness.
- Keccak slots. T_keccak holds one permutation per warden: 128 rows (5 slots) up to ν = 5, 256
  rows (10) up to ν = 10 and 512 rows (21) up to ν = 16. Those are where the cost steps up (see
  Measured numbers).
- Lanes. Package v3 gives each warden one squeeze block, six mask fields. Seven or eight lanes
  would need a second block, which T_tmss does not prove (a squeeze row chained to the first),
  so such policies are refused.
- Closed census. Voters and weights are fixed when the election is created; a voter enrolled
  later cannot vote.
- Public weights. The census lists every voter's weight and each proof carries its voter's, so
  weights are not private, and they can reveal votes through the tally: with yes/no ballots and
  weights 1, 2, 4, …, each vote is one bit of the published weighted tally. Nothing refuses such
  weights; the organizer must not choose them.
- Browser page. The WASM prover runs and is timed in Node (V8). There is no browser page or
  web worker wrapper yet, and the package itself is still built natively; building it in WASM is
  a follow-up.
- Policy distribution. The policy file reaches the hub, the wardens and the voters out of band;
  the signed params fix its rules through `ballot_rules`, so a wrong file only makes that binary
  refuse the election's ballots. There is no CLI to build one (the organizer uses the Rust API). A
  registered policy cannot be replaced without restarting the binary with the file removed.
- Production binaries. Both serve verified ballot-STARK elections with a registered policy
  only, from creation and the key ceremony on. The binaries mirror the stock flags rather than share their code (the stock CLI is private to its binary),
  so a new stock flag has to be added here too. Built together with the e2e tests, the wardens
  crates carry their `test-hooks` code (inert by default); release builds use `-p node`.
- Residual complaints. A residual larger than the same ν − r + 1 wardens can prove before
  `tally_deadline` still fails the election ([Proven complaints](#proven-complaints)); all but the
  offline case need only voters, sent in the last minutes or under sustained load. The hub path of
  one complaint is about 70 ms end to end; its throughput under parallel uploads is not measured.
- Liveness under a lying warden. A lying NACK holds an honest package for at least
  `quarantine_timeout` (2 min, longer after backoff), and the close waits for held packages up to
  `tally_deadline` from the close request or the scheduled end; one still held then stays out of
  the tally. A silent connected warden costs at
  most `silent_batches` × `nack_grace` (30 s) per silent spell; a warden that lowers its progress
  slowly can keep the freeze waiting until `ready_deadline`.
