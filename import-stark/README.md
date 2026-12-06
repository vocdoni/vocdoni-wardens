# vocdoni-wardens-stark

A zero-knowledge STARK for one ballot of vocdoni-wardens, the masked Shamir voting protocol. The
voter proves, in WASM or natively, that the ballot package is well formed and that the voter holds
a credential from the election's CSP. The hub checks the proof before it admits the ballot. The
proof reveals nothing about the vote, the weight or the credential beyond what the package already
shows.

It also holds the other proofs of a verified election, in which revotes are always hidden: the
hub's selection proof (which logged entries count, without saying whose they are), the wardens'
zero proofs and tally proofs, and the complaint proofs, each behind its vocdoni-wardens trait
([Verified elections with hidden revotes](#verified-elections-with-hidden-revotes)).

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
   share `s_i = f(i)`. Warden `i` has one SHAKE256 stream (package v4), keyed with `K_i` and bound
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

Ballot proofs belong to verified elections. A verified election (`FLAG_VERIFIED` in the signed
params) always hides revotes ([Verified elections with hidden revotes](#verified-elections-with-hidden-revotes)):
its package carries the handle `t`, and its envelope carries the handle opening and no voter key or
signature. Outside verified elections the wardens package carries the voter id and a signature, so
a ballot v4 proof does not fit it. The hub and every warden run their own
`circuit::validator::StarkValidator` as `BallotValidator`: the hub admits a package only with a
valid proof, and a warden acks custody of a batch only after every proof in it verifies against
the package it stores, so a hub that skips the check or changes an `e_i` after checking gets no
custody. The voter side (`circuit::voter::build_ballot`) verifies its own proof before it returns
the envelope, because one bad envelope costs its batch an offer round.

## Verified elections with hidden revotes

The claim, and the only one (vocdoni-wardens `docs/specs/2026-12-06-hidden-revotes-design.md`):
revotes are hidden. Someone who watched you vote, or to whom you showed your ballot, cannot tell
from the public record whether you voted again later, so a ballot you show is not proof of your
final vote. It holds if the hub does not help them, you keep control of your enrolment secret
and login, and you get a private moment to vote again before the close. It is not coercion
resistance or receipt-freeness. Every verified election works this way; there is no separate
mode.

What counts is each voter's last logged ballot, by the hub's private intake order, if it is outside
the exclusion set X (an excluded last ballot leaves the voter uncounted), and no dummy ballot. The
hub proves which entries those are without saying whose they are, every warden checks that proof
before it signs the freeze, and each warden proves that its partial sum counts exactly them. This
repository implements the five proof systems the wardens protocol injects: the ballot STARK (also
behind the hub's dummy ballots), the selection proof, the zero proof, the tally proof v2 and the
complaint proof.

```mermaid
flowchart LR
    V[Voter] -->|package + ballot STARK + opening| H[Hub]
    H -->|dummy ballots: ballot STARK| H
    H -->|epoch batches + proofs| W[Wardens x ν]
    W -->|STARK ok: custody acks or NACKs| H
    W -->|zero packages + zero proofs, at the ceremony| H
    W -->|complaint proofs, during voting| H
    W -->|Ready + residual complaints| H
    H -->|freeze request + selection proof + flags| W
    W -->|selection ok: r freeze acks| H
    W -->|partial sum + tally proof v2| H
    H -->|log, freeze cert, selection, zero packages, proofs| V
    V -->|verify_ballot_included| R[Included / Excluded / NotFound]
```

- **Enrolment.** The voter keeps a random 32-byte `sk_v` in the SDK keystore
  (`wardens_sdk::EnrolledVoter`, a 0600 file), never sent anywhere, and gives the CSP only
  `voter_id = SHAKE256(76 02 08 00 || sk_v)[0..32]`. The census and a public sorted list of dummy
  voter ids are fixed in the signed params (`census_root`, `dummy_root`).
- **Ballot.** `build_ballot(circuit, keys, sk_v, votes, credential, rng)` draws a fresh `rho`,
  builds package v4 under `t = SHAKE256(76 02 07 00 || eid || voter_id || rho)[0..32]`, proves it
  and returns `BallotEnvelope::verified(package, (voter_id, rho), proof)`. Nothing keeps `rho`
  (ruling RM7). Two envelopes of one voter share no field outside the opening, which only the hub
  sees; the voter id is in no package or proof byte (tested).
- **Dummies.** The organizer hands the hub each dummy's `sk_v` and CSP credential in
  `CreateElection.dummies` (checked first with `node::dummy::check_dummy`). After the key ceremony,
  before `Ready`, the hub proves one ballot of every dummy identity with
  `node::dummy::StarkDummyProver`; an identity without an admissible ballot fails the election
  (`DummiesUnprovable`), so no epoch can be held later by a dummy that cannot vote.
- **Admission.** The hub checks the proof and that the opening gives `t` and names a census or
  dummy id, keeps the opening sealed and never serves it. Every `epoch_secs` it ends an epoch: a
  uniformly random number of dummy ballots in `dummies_min..=dummies_max`, each a real ballot STARK,
  then the epoch's submissions and re-admitted packages in a random order, answered together at the
  boundary. A full epoch logs a fixed total, `max_epoch_intake + dummies_max` ballots and dummies
  (the submissions fill what the drawn dummies leave), so a flooder sees no dummy count. Nothing at
  admission depends on a voter's other packages.
- **Zero packages.** At the key ceremony each warden deals, through `zero::wardens::WardensZeroProver`,
  a package v4 under its dealer handle that shares 0 in every lane with a polynomial of degree at
  most 2(θ − 1), with a zero proof, and signs it on the wardens side. The hub, every warden and the
  SDK check it with `WardensZeroVerifier`.
- **Selection.** After X is frozen the hub proves, with `selection::wardens::WardensSelectionProver`,
  `b_k = last_k(voter_id, seq_k) · (1 − dummy_k)` over the whole log (an excluded last entry never
  resurrects an earlier one, ruling RM1), and publishes per entry and warden the masked flag
  `f~_{k,i} = F_k(i) + pad_i(k)` with `F_k(0) = b_k`, and `n_selected`, the selected entries outside
  X. The intake numbers `seq_k` stay private; the adapter passes each as its rank. Each warden
  verifies the proof over its own log, X, the rolls and the signed flag tags before it acks the
  freeze; below the signed `min_selected` the hub publishes nothing and the election fails.
- **Tally.** Warden `i` proves with `tally_poc::wardens::WardensTallyProver` (relation v2) that
  `S_i = Σ_{k ∉ X} (f~_{k,i} − pad_i(k)) · (e_{k,i} − mask_k) + Σ_d (z_{d,i} − mask_d)`, with its keys
  and `Kf_i` private and `Kf_i` bound to its tag `hf_i`. The flags double the degree, so the tally
  interpolates from 2θ − 1 sums, and a verified election needs `ν ≥ 3θ − 2`.
- **Verification.** `verify_verified_election(client, eid, trusted, &Verifiers { tally,
  complaints, selection, zero, validator })` checks the log, the rolls, every zero package, the
  freeze and its complaints, the selection proof, the certificate and every tally proof v2, and
  with a `StarkValidator` every ballot proof too.

**What the voter check means.** `wardens_sdk::verify_ballot_included(trusted, params, receipt,
data, verifiers)` takes the receipt (the package digest) and no opening, runs every check above
and answers `Included` (logged, outside X, under the verified tally), `Excluded` (a warden proved
it unopenable with a valid complaint) or `NotFound`. `Included` means "counts unless you voted again
later": there is no counted bit, because whether a ballot counts depends on later ballots of the
same voter, which is exactly what nobody else may see. The selection proof shows that each voter's
last logged ballot counts if it is outside X, and that no other ballot of that voter does.

**Who is trusted for what:**

| Party | Trusted for | Not trusted for |
|---|---|---|
| Hub | Liveness; the content and order of the log; the order of one voter's ballots (its private intake sequence, ruling RA1: it could count a voter's earlier ballot instead of the last); not revealing which entries are whose (it sees every opening, so revote hiding needs it not to collude with the coercer) | Counting a dummy, an excluded entry, two ballots of one voter or a ballot nobody sent (selection proof); excluding an honest package (complaint proofs); a wrong sum (tally proofs); altering a ballot (every warden checks every proof) |
| Wardens | Liveness: r of them for the freeze, 2θ − 1 for the tally; privacy: fewer than θ colluding learn nothing about a vote or a selection bit | Exclusions, arithmetic, the selection (each is proven) |
| CSP | Eligibility and weights | Voting for an enrolled voter: it never sees `sk_v`, and the ballot proof shows knowledge of it |
| Voter | Nothing | A bad ciphertext only gets its own package rejected or excluded |
| Proof systems | Soundness at the stated bits (below) | |

**Costs** at 200 voters, 20 % revotes, ν = 7, θ = 3: see [Measured numbers](#measured-numbers).
The voter pays one ballot proof per ballot (1.0 to 1.6 s native, 2.2 to 3.6 s in WASM at P16).

**Limits:**

- Selection cap. Until the cross-chunk protocol (RC2) is audited, an election logs at most 2^16
  entries (ballots, dummies and held packages) and the census plus the dummy list hold at most
  2^20 ids; the params, the hub and the selection proof all enforce it.
- Security bits. Each proof is quoted with conjectured bits (the proximity-gap conjecture) and the
  much lower proven list-decoding bits. Ballot proof: 101.3 to 102.3 conjectured, about 60 proven
  (P16). Complaint: 101.5 / about 60. Zero proof: 102.7 / about 60. A whole selection proof at the
  caps: at least 101.0 composed conjectured bits, about 57 proven (P16). A whole tally of up to 4096
  chunks: at least 100.9 composed conjectured bits, about 55 proven. The composed figures are union
  bounds over every chunk and the binding commitments; none reaches 128 bits.
- Revote hiding needs an honest hub. The hub sees every opening and the intake order; a hub that
  tells the coercer breaks the claim. Network observers and the timing of the final epoch are
  outside it (RH5; vocdoni-wardens README, "Hidden revotes").
- Intake order (RA1). Which of a voter's ballots is last is the hub's word.
- Non-impersonation rests on `sk_v`. A voter who hands over `sk_v` and its login hands over its
  vote; the CSP, which never sees `sk_v`, cannot ballot in the voter's name.
- `n_selected` is public: it counts the voters whose last ballot counts. A coercer who knows how
  many distinct voters took part can tell from it whether some revote happened, not whose.
- Dummy ballots. The hub proves each dummy's least valid ballot (`ballot::mode::filler_ballot`, a
  bounded complete search). A policy whose mode has none is refused at registration; a dummy whose
  credential or weight admits none fails the election before `Ready` (`DummiesUnprovable`), and
  the organizer can check each one beforehand with `node::dummy::check_dummy`. The policy must be
  installed at the hub before `CreateElection`.
- Data rules for a hub run as a service. Keep no per-member participation views or logs; the
  organizer sees `n_selected` and the tally only. Never serve, log or back up the openings, the
  intake numbers or `<data_dir>/secrets`, and keep backups of `hub.db` away from the key files; the
  hub deletes openings, dummy secrets and flag keys when the election ends.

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
wardens `ComplaintProver` and `ComplaintVerifier` traits, refusing an index outside `1..=ν`. Zero
packages are opened and complained about like ballots.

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
the rest of the batch at once and tells the submitter, at the end of the epoch, which ones it
holds (`BatchCommittedResponse.quarantined`). The warden proves the complaint in the background
and uploads it during voting; the hub checks it once and rejects the package for good.
`GET /packages/{digest}` then answers `Rejected { index, proof }`, which anyone checks with
`wardens_sdk::verify_rejection` against the verified key set. A held package with no valid
complaint after `quarantine_timeout` (2 min) is offered again inside a later epoch's batches and
stays held until a batch logs it. Abuse is bounded per package and per warden, never per voter:
holding, rejecting or logging one package never touches another package of the same voter.

The residual is what reaches the close: every bad package logged without its targeted warden's
proof, for example one logged while that warden was offline at its admission. The warden proves it
after catching up, and its Ready lists it for exclusion at the freeze. The election fails only if,
for each of ν − r + 1 targeted wardens, its residual exceeds what it proves before
`ready_deadline` (default 30 min): about `complaint_threads` × (time left after it caught up) /
0.9 s at P16 (vocdoni-wardens README, "Sizing"). Each bad package needs a census credential and a
valid ballot proof.

### Tests

`crates/e2e` runs real elections in one process (a hub and ν warden nodes, every real proof
system, ν = 4, θ = 2, eight weighted voters at most, one or two dummy ballots per epoch; about 2.5
minutes on two test threads):

- `full.rs`: CSP issuance (half by email code), three revotes of two voters in later epochs, four
  forged envelopes refused at admission (another voter's proof, no proof, a foreign CSP key, a voter
  outside the census). Only each voter's last ballot counts and no dummy does (a dummy's ballot has
  a 1 in the last field); `verify_verified_election` with a ballot audit passes; every receipt,
  earlier ballots included, is `Included`, a random digest `NotFound`, and a mirror's altered
  ballot proof fails the audit.
- `verified.rs`: a revote that only an offline warden cannot open is excluded by its catch-up
  complaint and the voter's earlier ballot is not counted either (`n_selected` drops by one,
  `Excluded` and `Included`); three bad ciphertexts rejected at admission by real complaint proofs;
  `min_selected` above the turnout fails the election `BelowMinSelected` with no selection
  published; a hub that changes one published flag gets no freeze ack (`TallyTimeout`), while
  wardens with an accept-all selection verifier ack it and the run ends `Inconsistent`; a warden
  whose zero package fails its zero proof keeps the election from `Ready` (`CeremonyTimeout`); one warden down at the close
  still finishes on 2θ − 1 = 3 proven sums; at ν = 7, θ = 3 a warden that signs its sum plus one and
  one that replays another's proof are rejected and five sums tally; a hub that alters `e` or
  replays a logged package gets no custody; a lying NACK is re-admitted; a forged complaint is
  refused; and the acceptance test (ruling RH7) with real ballot and dummy proofs, clocked 8 s
  epochs and seeded epoch draws: a run where the watched voter votes again and one where another voter votes instead show
  a coercer the same answers, statuses, boundary timing, batch sizes, package sizes and errors,
  and proof sizes within one 32 KiB band.

`crates/node/tests/smoke.rs` starts the hub and four wardens from their command lines and runs a
verified election with 4 s epochs, one or two dummies each, a revote and a bad ciphertext.

## Architecture

| Crate | What it holds |
|---|---|
| `crates/ballot` | No Plonky3. Ballot modes and their native check, policy and its digest, packing and the tally decoder, public-value layout, witness encoding, and the native references: `shake_ref` (the per-warden SHAKE256 stream permutation that gives `h_i` and the masks), `handle` (`voter_id_from_secret` and the handle `t`), `keccak_ref`, `mldsa_ref` (ML-DSA-65 verification that records the witness), `rq_ref` and `cspvk` (the constants derived from the CSP key). |
| `crates/circuit` | The tables, the statement, the prover and verifier (`ElectionCircuit`), the proof wire format, the hub's `StarkValidator` and the voter's `build_ballot`. `STATEMENT.md` documents the AIR. |
| `crates/wasm` | The wasm-bindgen entry `prove(policy, package, witness, credential)`, its timed variant, and the timing harness (`run.mjs`, examples `fixture`, `native`, `verify`). |
| `crates/tally-poc` | The warden tally proof: relation v2 (`tally_poc::v2`) proves warden `i`'s flagged sum over the log entries outside X plus its zero-package shares, in chunks chained into one proof per warden; `tally_poc::wardens` implements the wardens `TallyProver` and `TallyVerifier` v2 with it. Relation v1 (the counted set) is deprecated and test-only. `README.md` has the statements and the numbers. |
| `crates/selection` | The hub's selection proof: every handle opens to an enrolled id, the log sorted by `(voter_id, seq)`, the last real entry of each voter selected, the flags sharing each bit; `selection::wardens` implements the wardens `SelectionProver` and `SelectionVerifier`. `README.md` has the statement, the chunking and the numbers. |
| `crates/zero` | The zero proof: a dealer's package shares 0 in every lane at degree 2(θ − 1), masked and tagged like a ballot; `zero::wardens` implements the wardens `ZeroProver` and `ZeroVerifier`. |
| `crates/complaint` | Proven complaints: a zero-knowledge proof that warden `i`'s ML-KEM-768 decapsulation of a package's ciphertext does not reproduce its `h_i`, revealing nothing else, with the native ML-KEM reference and its ml-kem 0.3.4 differentials. `complaint::wardens` implements the wardens `ComplaintProver` and `ComplaintVerifier` with it. `README.md` has the relation, the constraints and the numbers. |
| `crates/node` | The production binaries `wardens-hub-verified` and `warden-verified`: the stock wardens daemons with the `StarkValidator`, the dummy prover (`node::dummy`) and the selection, zero, tally and complaint proofs always injected, and election policies loaded from a directory ([Running a verified deployment](#running-a-verified-deployment)). |
| `crates/e2e` | The end-to-end tests ([Tests](#tests)) and the election benchmark (`examples/election_bench.rs`). |
| `vendor/p3-goldilocks` | `p3-goldilocks` 0.8.0 with only the Poseidon files removed (`UPSTREAM.md`, checked by `scripts/check-vendor.sh`). |

The vocdoni-wardens crates come in as git dependencies pinned to
[vocdoni-wardens](https://github.com/vocdoni/vocdoni-wardens) commit `4ff70ed` on `main` (hidden
revotes: package v4 handles and openings, epochs with a fixed full-epoch total and dummies proven
before `Ready`, flag keys, zero packages with their dealers, the selection the hub verifies
itself, the freeze with the selection and zero set, tally v2 traits, `verify_ballot_included`, the
keystore). To work on both repos at once, point the six entries in the root `Cargo.toml` at a
local checkout with `path = "../vocdoni-wardens/crates/…"`.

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
  memory (about 1 GB from 10 wardens up). P8 (cargo feature `fri-p8`: blow-up 8, 34 queries, no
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
| P8 | 5 / 3 | 0.62 s / 0.60 s | 1.41 s / 1.24 s | 419 MB | 12 ms | 2.20 MB |
| P8 | 9 / 5 | 0.63 s / 0.62 s | 1.41 s / 1.24 s | 419 MB | 12 ms | 2.21 MB |
| P8 | 10 / 5 | 1.03 s / 1.01 s | 2.23 s / 2.01 s | 536 MB | 13 ms | 2.22 MB |
| P8 | 16 / 9 | 1.04 s / 1.02 s | 2.24 s / 2.02 s | 611 MB | 12 ms | 2.22 MB |
| P16 | 5 / 3 | 1.00 s / 1.10 s | 2.21 s / 1.98 s | 643 MB | 10 ms | 1.51 MB |
| P16 | 9 / 5 | 1.02 s / 0.97 s | 2.34 s / 2.06 s | 644 MB | 10 ms | 1.51 MB |
| P16 | 10 / 5 | 1.61 s / 1.58 s | 3.56 s / 3.18 s | 1022 MB | 10 ms | 1.52 MB |
| P16 | 16 / 9 | 1.61 s / 1.58 s | 3.55 s / 3.17 s | 1023 MB | 10 ms | 1.53 MB |

Verification also builds the per-election state once: 13 to 17 ms (P8) or 16 to 21 ms (P16).
Proof sizes vary by a few kilobytes between runs because of the hiding randomness; the WASM
memory varies by up to about 150 MB within a band.

The step from ν = 9 to ν = 10 is the Keccak table: it holds `10 + ν + 2` permutations of 24 rows
(the two for voter_id and the handle included), so it is 512 rows up to ν = 9 and 1024 rows from
ν = 10 to ν = 16. Within each band the cost is flat, and ν = 16 costs the same as ν = 10. These
runs were on a shared machine, so native times vary by about 10% between runs.

### A whole election

`crates/e2e/examples/election_bench.rs` times one verified election end to end: a real hub and
seven warden nodes in one process, every real proof system, P16, one thread per proof (no
`parallel` feature), 8 fields (2 lanes), 200 weighted voters, 40 revotes (20 %), ν = 7, θ = 3, 25
ballots per epoch and 1 to 3 dummy ballots per epoch, in a `MemoryMax=22G` scope on the machine
above (shared, load about 5). The tally proofs run one at a time, so each warden's figure is its
own; in a deployment the wardens prove in parallel on their own machines. Measured against an
earlier wardens snapshot (`b4c2216`) with 64 dummy identities, not re-run at `4ff70ed`, which
leaves the timed proofs unchanged and adds the hub's own check of the selection proof and one
dummy proof per dummy identity before `Ready` (about 1 s each). 261 entries were logged
(240 ballots, 21 dummies) in 11 epochs (10 submissions and the close).

| Step | Count | Mean | Max | Notes |
|---|---|---|---|---|
| Ballot proof, WASM (voter) | 1 per ballot | 2.21 to 2.34 s cold, about 2 s warm | | From the table above (ν ≤ 9 band, 0.64 GB) |
| Ballot proof, native (this run) | 240 | 1.22 s | 1.35 s | 8 at a time; 39 s wall for all 240 |
| Admission per epoch (25 ballots) | 10 | 2.02 s | 3.03 s | Submission to answer: custody by 7 wardens that each verify every proof, the epoch's dummies included |
| Dummy ballot proof (hub) | 25 | 1.03 s | 1.20 s | Proved while the epoch runs, off the answer's path; the last epoch's were proved for an epoch the close ended |
| Zero proof (per warden, key ceremony) | 7 | 0.41 s | 0.44 s | The whole ceremony with zero packages took 1.3 s |
| Selection proof (hub) | 1 | 24.3 s | | 261 entries, 2 chunks, 1.81 MB |
| Tally proof v2 (per warden) | 5 | 11.5 s | 11.5 s | 1.6 MB each with the zero chunk; the result came once 2θ − 1 = 5 were in |
| Close to `Finished` | 1 | 90.8 s | | Selection, freeze, then the tally proofs one at a time |
| `verify_verified_election` | 1 | 0.71 s | | 1.79 s with the ballot audit (261 ballot proofs) |
| Voter check (`verify_ballot_included`) | 1 | 0.65 s | | On fetched data (32 ms to fetch from a local hub) |

Scaling, from the crate READMEs (P16, one thread unless noted): a selection chunk holds about 280
entries at ν = 5 and 160 at ν = 16 and costs about 23 s on one thread, 4.2 s on 32 (12 GB, 0.87 MB),
linear in the chunks up to the 2^16-entry cap (`crates/selection/README.md`); a tally chunk holds
603 entries and costs 23 s on one thread or 4 s on 32 (12 GB, 0.76 MB), 2.6 s at 64 entries and
11.2 s at 256 (`crates/tally-poc/README.md`); a zero proof costs 0.16 s at ν = 5 and 0.63 s at
ν = 16 (`crates/zero/README.md`); a complaint 0.90 s (`crates/complaint/README.md`).

## Running it

You need Rust 1.99.1 (from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target),
and Node 22 for the WASM harness. The wardens crates are fetched from GitHub at the pinned rev.

```sh
cargo test --release --workspace -- --test-threads=2   # every test; release is required for proving tests
cargo test --release -p e2e -- --test-threads=2 --nocapture   # the elections, with their timings
cargo test --release -p node -- --nocapture            # the binaries' smoke test
# the election benchmark, in a memory-capped scope (one tally proof at a time)
systemd-run --user --scope -p MemoryMax=22G -p MemorySwapMax=0 env VOTERS=200 REVOTE_PCT=20 \
  NU=7 THETA=3 PER_EPOCH=25 E2E_PROVE_THREADS=8 cargo run --release -p e2e --example election_bench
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
| `wardens-hub-verified` | `StarkValidator` for every election, `StarkDummyProver` over it, `WardensSelectionProver`, `WardensSelectionVerifier` (the hub checks its own selection output), `WardensZeroVerifier`, `WardensTallyVerifier`, `WardensComplaintVerifier` | `--policy-dir`, `--policy-rescan-secs`, `--max-quarantine`, `--max-held-per-warden`, `--max-unproven-nacks`, `--silent-batches` and the verified timers: `--ready-deadline-secs`, `--max-tally-deadline-secs`, `--quarantine-timeout-secs`, `--nack-grace-secs`, `--reconnect-grace-secs`, `--progress-stall-secs`, `--selection-deadline-secs` |
| `warden-verified` | its own `StarkValidator`, `WardensZeroProver`, `WardensTallyProver`, `WardensComplaintProver`, `WardensSelectionVerifier`, `WardensZeroVerifier`, `WardensComplaintVerifier` | `run`: `--policy-dir`, `--policy-rescan-secs`, `--complaint-threads`, `--progress-interval-secs`; `policy --file F` checks a signed policy file and prints what it commits to (with the revote params: dummies, epoch length, dummies per epoch, intake, `min_selected`) and its signer; `policy sign --key K --input P --out-dir D` signs one (organizer side) |

The epochs, the dummies and `min_selected` are election params (`RevoteParams`), signed by the
organizer with the rest, not binary flags: the organizer sets them in
`wardens_sdk::RevoteSpec` (or `ElectionParams::revotes`) and hands each dummy's `sk_v` and CSP
credential to the hub in `CreateElection.dummies`; the hub proves dummy ballots with the
election's registered policy, so an election whose policy is not installed at the hub when the
key ceremony ends fails before `Ready` (`DummiesUnprovable`).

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

An example with four wardens on one machine (`ν = 4`, `θ = 2`; a verified election needs
`ν ≥ 3θ − 2`):

```sh
D=~/.cache/vocdoni-wardens-stark/demo; mkdir -p $D
for i in 1 2 3 4; do target/release/warden-verified keygen --data-dir $D/w$i; done \
  | awk '{print $1" warden-"NR}' > $D/trusted.txt     # `<slh_pk hex> <name>` per line
cp $D/trusted.txt $D/registry.txt                     # the hub registry, same format

target/release/wardens-hub-verified --listen 127.0.0.1:8700 --data-dir $D/hub \
  --registry $D/registry.txt --policy-dir $D/hub/policies \
  --ready-deadline-secs 1800 --tally-deadline-secs 3600 &
for i in 1 2 3 4; do
  target/release/warden-verified run --data-dir $D/w$i --hub http://127.0.0.1:8700 \
    --trusted $D/trusted.txt --policy-dir $D/w$i/policies --complaint-threads 4 &
done
# per election, before CreateElection: install the organizer-signed policy file everywhere
for d in $D/hub/policies $D/w1/policies $D/w2/policies $D/w3/policies $D/w4/policies; do
  cp <election id hex>.policy $d/
done
```

Elections are then created, voted and verified through `wardens-sdk` as in
`crates/node/tests/smoke.rs`, which starts the hub and four wardens from these entry points
(parsed from command lines) and runs one verified election with clocked epochs, dummy ballots, a
revote and a bad-ciphertext voter rejected at admission. Size a warden for the tally proof (about
12 GB per concurrent 603-entry chunk at P16, 6 GB at P8) and for `complaint_threads` × 0.6 GB of
complaint proofs, and set `ready_deadline` from the residual bound under
[Proven complaints](#proven-complaints). Size the hub for the selection proof (one chunk at a
time, about 12 GB at P16 and 6 GB at P8) and for one dummy ballot proof per dummy per epoch, which
must fit in `epoch_secs`.

## Known limits and follow-ups

- Proof size. A proof is 1.5 to 2.2 MB, depending on the profile. Each FRI query opens a full row
  of every table, so size follows total width and query count. The hub stores and checks every
  proof, so this costs bandwidth and disk, not correctness.
- Keccak slots. T_keccak has room for 21 permutations up to ν = 11 and 42 from ν = 12; ν = 16
  uses 26. ν = 12 is where the table steps up (see Measured numbers).
- Lanes. Package v4, like v3, gives each warden one squeeze block, six mask fields. Seven or
  eight lanes would need a second block, which T_tmss does not prove (a squeeze row chained to the
  first), so such policies are refused.
- Open census. Voters must get credentials before the election is created. An open census,
  where CSP voters are not known in advance and the STARK alone admits them, is not built.
- Plain elections. Ballot proof v4 carries the handle, so it serves verified elections only;
  outside them the wardens package carries the voter id and a voter signature.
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
  `ready_deadline` still fails the election ([Proven complaints](#proven-complaints)). The hub path
  of one complaint is about 70 ms end to end; its throughput under parallel uploads is not measured.
- Liveness under a lying warden. A lying NACK holds an honest package for at least
  `quarantine_timeout` (2 min, longer after backoff), and the close waits for held packages up to
  `tally_deadline` from the close request or the scheduled end; one still held then stays out of
  the tally. A warden that lowers its progress slowly can keep the freeze waiting until
  `ready_deadline`.
- Hidden revotes. The selection cap (2^16 entries) stands until the cross-chunk selection protocol
  is audited; the acceptance test runs on one machine and does not model network observers.
