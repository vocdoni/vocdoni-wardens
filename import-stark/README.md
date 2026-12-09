# vocdoni-wardens-stark

A zero-knowledge STARK for one ballot of vocdoni-wardens, the masked Shamir voting protocol. The
voter proves, in WASM or natively, that the ballot package is well formed for its census weight.
The hub checks the proof before it admits the ballot, and every warden before it acks it. The
proof reveals nothing about the vote beyond what the package and the public weight already show.

The proof is a Plonky3 0.8.0 batch STARK over Goldilocks: four tables linked by LogUp buses, with
hiding FRI and BLAKE3 Merkle trees. There is no Poseidon anywhere in the build, and no Keccak or
SHAKE in the ballot statement.

## What the proof shows

A voter sends the hub a package: for every warden `i`, a lattice commitment `(t0_i, t1_i)` to the
warden's share, plus an ML-KEM ciphertext that carries the warden's key `K_i`. Warden `i` derives
the seed of its opening from `K_i` and the ballot's `ctx`, expands it to the short vector
`r_i ∈ R^18` (`R = F_p[X]/(X^256 + 1)`, coefficients in `[−127, 127]`) and checks that
`t0_i = A·r_i`; the share `s_i` is what `t1_i` then reveals. The proof shows the following about
the package, with everything secret kept private (the votes, the Shamir polynomials and the
vectors `r_i`).

1. The ballot follows the election's rules (the DAVINCI ballot modes). There are `n` fields,
   each value in `[min_value, max_value]`, values unique if the mode asks for it, and a cost
   `Σ v^e` within `[min_value_sum, limit]`. The limit is the voter's weight when
   `cost_from_weight` is set, `max_value_sum` otherwise. The weight is the voter's census
   weight, a public input that the verifier supplies and checks to be in `[1, max_weight]`.
2. The values are packed correctly. The `n` values, or `weight·v` when the election is
   weighted, go into a few field elements ("lanes"), `k` slots of `B` bits each (see
   [Packing](#packing)).
3. The package is a correct Shamir sharing of those lanes, committed. For each lane there is a
   polynomial `f` of degree below the threshold `θ`, with `f(0)` the lane, and warden `i` gets the
   share `s_i = f(i)`. For every warden there is an `r_i` with every coefficient in `[−127, 127]`
   such that `t0_i = A·r_i` and `t1_i = s_i + π(b·r_i)`, where `A` and `b` are the election's
   public matrix. So all the wardens' shares lie on one polynomial per lane, whatever the
   commitments hide.

The ballot's freshness and binding come from the package, not from a constraint: the package digest
(the wardens `pkg_digest` of the whole package, ciphertexts included) goes into the public values,
and the Fiat-Shamir transcript binds it.

The public inputs are the policy digest, the package digest, every `t0_i` (in NTT form, as the
package carries it), every `t1_i` and the voter's census weight. The verifier rebuilds them from the
package, the census and its own copy of the policy. It never reads them from the proof.
`crates/circuit/STATEMENT.md` lists them with their layout.

Who may vote, and with what weight, is not in the proof. The organizer's census lists
`(voter_id, weight)` and is fixed by the signed params; `voter_id` is the hash of the voter's
ML-DSA key, and every package travels with that key and the voter's signature over the package
digest. The hub at admission, every warden before it acks a batch and any auditor on the log check
the same three things (wardens `admission::check_eligibility`): the key hashes to the package's
`voter_id`, that id is in the census, and the signature verifies. Only then is the proof checked,
with that entry's weight.

### Why ML-KEM and the seed are not in the circuit

The STARK does not prove that the ciphertext for warden `i` carries `K_i`, nor that `r_i` is the
expansion of the seed derived from it. It does not need to. Warden `i` checks both natively
(`check_share`): it decapsulates `K_i`, derives the seed, expands `r_i` and tests `A·r_i = t0_i`.
A passing check and a valid proof give two short openings of `t0_i`; unless they are equal they
solve MSIS (wardens README, "Security contract"), so the warden's opening is the proven one and
the share it reads is the share the proof shows. A bad ciphertext or a wrong commitment only
stops that warden from opening the voter's own ballot, and then a [proven complaint](#proven-complaints)
excludes it. It cannot move another ballot or the tally. Leaving ML-KEM out keeps the proof small.

The ciphertexts are still bound to the proof, through the package digest in the public inputs.
No constraint reads that digest; the Fiat-Shamir transcript binds it. A relay that changes or swaps
a ciphertext therefore gets the proof rejected and cannot have an honest ballot excluded at the
tally, even without the voter's signature over the package. The hub keeps every ballot proof and
serves it with the log, so a voter or auditor can check them again
([Aggregate openings](#aggregate-openings)).

`crates/circuit/STATEMENT.md` is the exact statement: every table, column and constraint group
with its ID, and why each group is sound. The security contract of the whole scheme, with its
assumptions, is in the [vocdoni-wardens README](https://github.com/vocdoni/vocdoni-wardens#security-contract);
this README does not repeat it.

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
- Census up to 1,000,000 (the wardens `MAX_CENSUS`). The proof has no census capacity of its own:
  it covers one ballot, and the tally is checked by the aggregate opening, not by a proof.
- At most 6 lanes (`L`, below), which bounds the width of T_prod. With one slot per lane
  (`B ≥ 32`), 7 or 8 fields give 7 or 8 lanes and the policy is refused (`PolicyError::Lanes`).
- The wardens params must be version 4 (the lattice profile). `validate` refuses any other
  version (`PolicyError::ParamsVersion`).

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
    0x02 || 0xB4 0xC4 || n || min_value, max_value, max_value_sum, min_value_sum,
    max_weight (u64 LE) || e || flags || B || k || L || profile (40 bytes))
```

`0x02` is the rules encoding version. `0xB4 0xC4` are the version bytes of the ballot and
complaint proofs (`PROOF_SUITE`; each crate asserts its own at compile time), so the digest also
names the statements and the FRI profile the election needs. `flags` packs `unique_values`,
`cost_from_weight` and `weighted` in bits 0 to 2; `B`, `k` and `L` are the [packing](#packing).
`profile` is `wardens_crypto::lattice::profile_bytes`: the profile id, `d`, `n`, `m`, the bound,
`σ` and the digest of the sampler table, so a verifier only serves elections under the lattice
profile it was built with. The params themselves are not in the digest, which they carry. The
organizer signs it with the rest of the params in `CreateElection`, so an election has one set of
rules: a policy whose rules hash to anything else fails `validate` (`PolicyError::BallotRules`),
and `StarkValidator` refuses every ballot of params whose `ballot_rules` is not its registered
policy's.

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
for that weight (see [Aggregate openings](#aggregate-openings)). The voter SDK
(`circuit::voter::build_ballot`) verifies its own proof before it returns the envelope, because
one bad envelope makes the hub reject its whole batch.

## Aggregate openings

A voter can check that its ballot was counted without trusting the hub. The election's params
carry `FLAG_VERIFIED` (vocdoni-wardens README, "Verified mode" and "Verified tally"), and the
policy is registered with that flag, so it is part of the circuit's params digest. Then:

- The hub and every warden run their own `StarkValidator`. A warden acks custody of a batch only
  after every package in it passes the eligibility check, its ballot proof verifies, for the
  voter's census weight, against the package it stores, and its own seed opens the package's
  commitment `t0_i`.
- A package a warden cannot open is resolved at admission: the warden NACKs it at custody, the
  hub holds it in quarantine and logs the rest of the batch at once, and the warden's complaint
  proof rejects it during voting ([Proven complaints](#proven-complaints)).
- After the close each warden signs a Ready that lists the final packages it still cannot open
  (the residual, for example packages logged while it was offline), each with a complaint proof.
  The hub freezes on a quorum r = ⌊(ν + θ − 1) / 2⌋ + 1 of Ready messages (ν = 5, θ = 3: 4), and
  r wardens sign the freeze over the counted set: each voter's last package, minus the packages
  those Ready messages list.
- A warden then publishes one signed partial: its aggregate opening `(S_i, R_i)` over the counted
  set and the counted-set digest. `S_i` is the sum of its shares and `R_i` the sum of its `r`
  vectors as integers (4,608 `i32` coefficients). The opening is checked, with no proof,
  against the public commitments. The hub, and every verifier, adds up that warden's `t0` and
  `t1` over the counted set it rebuilds from the log, `T0` and `T1`, and tests, in this order,
  that every coefficient of `R_i` is at most `count · 127` in absolute value (on the integers,
  with `count` the checker's own), that `A·R_i = T0` and that `S_i = T1 − π(b·R_i)`. The hub drops
  a partial that fails, and the tally comes from the θ valid ones.
- The voter runs `wardens_sdk::verify_ballot_counted` with its receipt (the package digest), the
  params it voted under and the trusted warden keys, on data from the hub or any mirror.

```mermaid
flowchart LR
    V[Voter] -->|package + ballot STARK| H[Hub]
    H -->|custody offer + proofs| W[Wardens x ν]
    W -->|STARK ok and seed opens: custody acks or NACKs| H
    W -->|complaint proofs, during voting| H
    H -->|freeze request| W
    W -->|Ready + residual complaints| H
    W -->|r freeze acks| H
    W -->|partial: aggregate opening S_i, R_i| H
    H -->|log, freeze cert, packages, proofs| V
    V -->|verify_ballot_counted| R[Counted / NotCounted / NotFound]
```

`Counted` establishes that the receipt's package is in the log under the freeze certificate of
r wardens, that it is its voter's last package and not excluded, and that every published
partial opens the commitment sum of the counted entries the voter rebuilt from the logged
packages. So the published tally contains the ballot's shares exactly as its ballot STARK bound
them, and every counted ballot passed the STARK at each warden that acked it. The SDK checks the
eligibility of every logged package from the log (voter keys and signatures, 5,261 bytes per
ballot) and the census, always. Given a `StarkValidator`, it also fetches every logged
package's ballot proof and verifies it with the census weight, so ballot validity need not rest on
the wardens (`fetch_verified_election_data(.., true)` and `Some(&validator)`).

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
- Assumptions of the aggregate check. An accepted wrong sum yields an MSIS solution, and the
  ballot proofs are assumed to have joint knowledge extraction. The vocdoni-wardens README,
  "Security contract", states these, the lattice parameters and the sampler budget; this repository
  does not restate them.
- Privacy. Fewer than θ wardens learn nothing about a vote; θ colluding wardens can open any
  ballot. The ballot and complaint proofs are zero knowledge and reveal no share, key or `r`.
  A published aggregate opening reveals one warden's sum of shares and of randomness over the
  counted set, not any single ballot's.

What it does not trust: wardens for exclusions. A package is rejected or excluded only with a
valid complaint, which an honest package does not have, so no set of wardens can keep it out (a
lying NACK delays it, and keeps it out only if re-admission is still behind when the close
runs), and a voter who sends bad ciphertexts only gets its own ballot out. `NotCounted(Excluded)`
and a `Rejected` status rest on a complaint proof the voter checks itself
(`verify_ballot_counted`, `verify_rejection`).

Constant time. The native lattice operations in `wardens-crypto` (field arithmetic, the NTT, the
sampler scan, the seed derivation, the opening sums) are constant time on secret data; the
STARK provers here are not claimed constant time. The ballot prover indexes a range table by the
coefficients of `r`, and proving branches and allocates on witness data, so it must run where
timing and cache observers cannot see it (STATEMENT.md "Zero knowledge"; wardens README,
"Security contract").

The test is `crates/e2e/tests/verified.rs`, on a real hub and five warden nodes in one process
with the real ballot and complaint proofs. The main run has ν = 5, θ = 3 and 12 weighted voters
in three batches with two revotes, every warden with its own `StarkValidator`. Six forged
envelopes are refused at admission first: another voter's proof, no proof, a flipped proof bit, a
valid proof for a weight other than the census weight, a voter outside the census and a bad voter
signature. It then checks a freeze with all five Ready messages and four acks, the checked
aggregates (the tally finishes on the θ-th), `verify_verified_election`, `Counted` for every
voter's last receipt, `NotCounted(Superseded)` for the overwritten ones and `NotFound` for a
random digest, each with the SDK's ballot audit, which a mirror's altered ballot proof fails.
Further runs cover: ν = 16, θ = 9 with weights and revotes; all ten θ-subsets of the five
aggregates decoding to the same tally; a warden that publishes a wrong `S` or a wrong `R`, refused
by the hub, and an `R` above the bound, refused by the auditor; a swapped ciphertext; a proof or
package from another election; a replayed package; a hub that alters `e` in a custody offer; and
a `cost_from_weight` election with census weights 1 and 3, where a weight-1 voter's ballot of
cost 3, validly proved for weight 3, is refused (`InvalidProof`). The complaint runs are under
[Proven complaints](#proven-complaints).

Aggregate openings carry no capacity rule and no proof, so the census size sets no cap on the tally
beyond the wardens' `MAX_CENSUS`. A warden's partial still costs one re-decapsulation and one
re-derivation of `r` for every counted package, about 1.2 ms each (`check_share`), run on up to
`MAX_PROOF_THREADS` = 8 threads. `tally_deadline` must therefore cover `N × 1.2 ms / threads` plus the
close and freeze: about 150 s for `N` = 10^6 on 8 threads, 20 CPU-minutes in all.

### Proven complaints

The ballot STARK binds the ML-KEM ciphertexts and the commitments but proves neither that `ct_i`
carries `K_i` nor that the committed `t0_i` opens with the seed derived from it
([Why ML-KEM and the seed are not in the circuit](#why-ml-kem-and-the-seed-are-not-in-the-circuit)),
so a voter can send a valid ballot proof whose package warden `i` cannot open. That warden proves
a complaint with `crates/complaint`: a zero-knowledge STARK of what FIPS 203 decapsulation of
`ct_i` under its key gives, one of two claims. Public: the warden's signed `ek`, `ct_i`, `i` and
ctx, all rebuilt by the checker from the verified key set and the logged package. Private:
KeyGen's seed `d`, from which the proof re-derives the key `ek` encodes, and every intermediate
value.

- A seed claim. `ct_i` re-encrypts under the warden's key, and `s = SHAKE256(76 02 06 i ‖ K' ‖
  ctx)[0..32]` for the decapsulated key `K'`. The seed is published with the proof. The checker
  excludes the package only after a public mismatch check: it expands `r` from `s` and finds that
  `A·r ≠ t0_i`. If `s` opens `t0_i` the claim excludes nothing, and the wardens wrapper refuses to
  publish it.
- A malformed claim. `ct_i` is not an encryption the warden's key re-encrypts, so decapsulation
  gives the implicit-rejection key `J(z || ct)`. The claim excludes the package on its own, and
  that fallback key is never computed, proved or published.

An honest package has no valid complaint (decryption failure 2^-164.8 for an honestly generated
key). What a seed claim reveals is the warden's randomness `r_i` for that one ballot and so its
attempted share, which on a well-formed ballot is its actual share: that is why the wrapper never
publishes the seed of an honest package, and why a seed claim about a package that opens excludes
nothing. KEM shared keys are never published. A copied ciphertext under another ctx gives a seed
other than the victim's, which does not open the copied commitment: the copy is excluded and the
victim's seed stays private. `complaint::wardens` plugs the proof into the wardens
`ComplaintProver` and `ComplaintVerifier` traits, refusing an index outside `1..=ν`. A complaint
travels as one blob, `0x01 || seed || proof` or `0x02 || proof`.

The witness is the warden's decapsulation key for the whole election, proved on statements a
voter chooses, so each proof is zero knowledge on its own: hiding FRI with salted Merkle leaves,
the blind ring over the LogUp terminals, only the statement digest as public value, prover
randomness hedged with the seed and the statement (a broken OS RNG alone cannot repeat salts), and
witness code with a fixed shape that does not branch on secrets (`crates/complaint/README.md`,
"Zero knowledge"). The prover is not claimed constant time as a whole.

Complaint proof cost (`crates/complaint/README.md`, one complaint per proof):

| Profile | Prove, 1 thread / 32 threads | Verify | Proof | Peak RSS | Conjectured / proven bits |
|---|---|---|---|---|---|
| P16 | 0.89 s / 0.20 s | 19 to 24 ms | 1.30 MB | 0.57 GB | 101.48 / 59.97 |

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
less the time the freeze acks need, and only while q of the other wardens can
still ack those packages at admission (vocdoni-wardens README, "Sizing"). A warden proves about
`proving_slots` / 0.9 complaints a second: in 30 minutes
about 4 × 1800 / 0.9 ≈ 8,000 packages with 4 slots and 64,000 with 32. Each bad package needs its
own census entry, the voter's signature and a valid ballot proof, and names its `voter_id`
publicly.

Runs in `crates/e2e/tests/verified.rs` use the real ballot and complaint proofs at ν = 5, θ = 3:

- Rejected at admission. Bad ciphertexts (swapped, flipped, copied from another voter) with a valid
  ballot proof built after the edit are quarantined in a batch with honest ballots, each is `Rejected`
  with a proof that `verify_rejection` accepts, and the election finishes with the honest tally and
  nothing excluded. The claims are a seed claim, a malformed claim and a seed claim.
- A bad `t0` with a valid proof. A package whose `t0_5` is committed with a foreign seed opens for
  wardens 1 to 3; the offline warden 5 catches up and proves a seed claim, and the package is
  excluded at the freeze.
- A malformed ciphertext. A flipped `ct_5` gives a malformed claim and is excluded at the freeze.
- A false complaint. A seed claim about a package that opens is a valid proof; the hub refuses it
  and the ballot is counted. The same proof relabelled as malformed, or with a flipped seed or
  another warden, fails.
- A copied ciphertext. The copy is excluded and the victim's ballot is counted.
- A lying NACK. The hub refuses the unproven NACK, offers the package again after the
  `quarantine_timeout`, and the voter is `Counted`.
- A forged Ready. A forged complaint gets the warden's Ready refused; the hub freezes from the
  others.
- One warden down at the close. The other four freeze, certify and tally.

## Architecture

| Crate | What it holds |
|---|---|
| `crates/ballot` | No Plonky3. Ballot modes and their native check, policy, its digest and its census check, packing and the tally decoder, public-value layout, witness encoding (the Shamir coefficients and one opening seed per warden), and the native `keccak_ref` and `rq_ref` references (the latter evaluates at the roots of `X^256 + 1`, for the complaint's ring identities). |
| `crates/circuit` | The tables, the statement, the prover and verifier (`ElectionCircuit`), the proof wire format, the hub's and wardens' `StarkValidator` and the voter's `build_ballot`. `STATEMENT.md` documents the AIR. |
| `crates/wasm` | The wasm-bindgen entry `prove(policy, package, witness, weight)`, its timed variant, `lattice_kat()` and the harnesses (`run.mjs`, `kat.mjs`, examples `fixture`, `native`, `verify`). |
| `crates/complaint` | Proven complaints: a zero-knowledge proof of a seed claim or a malformed claim about warden `i`'s ML-KEM-768 decapsulation of a package's ciphertext, revealing nothing else, with the native ML-KEM reference and its ml-kem 0.3.4 differentials and the Keccak table. `complaint::wardens` implements the wardens `ComplaintProver` and `ComplaintVerifier` with it. `README.md` has the relation, the constraints and the numbers. |
| `crates/node` | The production binaries `wardens-hub-verified` and `warden-verified`: the stock wardens daemons with the `StarkValidator` and the complaint proof always injected, and election policies loaded from a directory ([Running a verified deployment](#running-a-verified-deployment)). |
| `crates/e2e` | The end-to-end tests (`verified.rs`): a weighted census, a real hub and five warden nodes in one process, forged envelopes, aggregate openings, proven complaints and voter receipts. |
| `vendor/p3-goldilocks` | `p3-goldilocks` 0.8.0 with only the Poseidon files removed (`UPSTREAM.md`, checked by `scripts/check-vendor.sh`). |

The vocdoni-wardens crates come in as git dependencies of
[vocdoni-wardens](https://github.com/vocdoni/vocdoni-wardens) pinned by `rev` in the root
`Cargo.toml`. This repository needs the lattice-commitment release: package version 5 (lattice
commitments and ML-KEM seeds), params version 4 (whose census carries the weights and which signs
`ballot_rules`), protocol version 5, hub schema 10 and warden schema 8; verified mode, the freeze
certificate, aggregate openings checked by the hub and every verifier, the complaint proof hooks,
the Ready quorum freeze, replay refusal, admission-time NACKs, quarantine, complaints, NACK strikes,
fair re-admission with backoff, the close that waits for held packages and one proving budget per
warden. To work on both repos at once, add a
`[patch."https://github.com/vocdoni/vocdoni-wardens"]` section that points each wardens crate at a
local checkout with `path = "../vocdoni-wardens/crates/…"`.

The proof has four tables. Each one does one job and passes values to the others over LogUp
buses with tagged tuples:

| Table | Rows | Job |
|---|---|---|
| T_ballot | 128 | Ballot-mode rules, packing |
| T_ntt | `max(128, next_pow2(18ν))` | The NTT of each warden's `r` in two stages, and the range of every coefficient of `r` |
| T_prod | `max(128, next_pow2(16ν))` | `t0 = A·r` slot by slot, `t1 = s + π(b·r)`, the Shamir polynomial through all shares, the public weight |
| T_range | 256 | The values `−127..127`, with multiplicities |

```mermaid
flowchart LR
  Ballot["T_ballot<br/>mode rules, packing"]
  Ntt["T_ntt<br/>NTT of r, range queries"]
  Prod["T_prod<br/>t0, t1, Shamir, weight"]
  Range["T_range<br/>-127..127"]

  Ntt -- "xfer (NTT chunks of r)" --> Prod
  Ballot -- "ballot_out (weight, lanes)" --> Prod
  Ntt -- "range (every coefficient)" --> Range

  Ballot -. blind .-> Ntt -. blind .-> Prod -. blind .-> Range -. blind .-> Ballot
```

The dotted `blind` ring is explained under Security. Everything that depends on the policy is an
AIR constant, a preprocessed column or a periodic column (the election's matrix `Â` and `b̂`).
Prover and verifier derive it from the policy and the election id, never from the proof, so the
setup is built once per election and cached.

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
  Plonky3's security module computes both on the real batch (all four tables, LogUp fingerprint
  included, with the degree and quotient chunks measured on the setup's packed lookups), and a unit
  test fails below 100 conjectured bits and below 59 proven bits, at ten shapes up to 16 wardens,
  6 lanes and 8 fields: 102.68 conjectured and about 60 proven (59.94 to 59.97). These are
  individual-proof classical estimates.
- FRI profile. One profile, P16: blow-up 16 (`log_blowup = 4`), 22 queries, a 16-bit proof of
  work on the queries (the prover grinds about 2^16 hashes) and a 2-bit proof of work on the
  batch combination. The complaint proof uses it with its own batch proof of work. It does not
  reach 128 bits.
- Conjectured, not proven, 100 bits. The ballot and complaint proofs have 102.68 and 101.48
  conjectured bits and about 60 proven (59.97 for the complaint). Soundness at 100 bits, and with
  it every exclusion and the ballot validity behind the tally, rests on the conjecture.
- Constant time. The STARK provers (ballot and complaint) are not claimed constant time: the
  ballot prover's range histogram is indexed by the coefficients of `r`, and trace generation
  branches and allocates on witness data. The native lattice operations of `wardens-crypto`
  (field arithmetic, NTT, sampler, seed derivation, opening sums) are constant time on secret
  data. Run the provers where timing and cache observers cannot see them.
- Sampler and known answers. The commitment randomness `r` is a discrete Gaussian sample from an
  integer table, with a statistical distance to the ideal truncated Gaussian below 2^-186.5 per
  coefficient (budget and certificate: wardens README, "Security contract"). The known answers for
  the NTT, the matrix, the sampler, the seed and the commitment are `wardens_crypto::lattice::kat`;
  this repository runs them under wasm32 (`scripts/wasm-kat.sh`, which builds the wasm library,
  wraps it with wasm-bindgen and runs `crates/wasm/kat.mjs`) and natively
  (`known_answers_pass_natively`).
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

AMD Ryzen 9 9950X3D (16 cores, 32 threads), rustc 1.99.1, release build, Node 22 (V8, simd128) for
WASM. The proving and verifying rows run on one thread; the ballot rows come from
`scripts/wasm-bench.sh ballot 3 <nu> <theta> 8` ("cold" is the first call in a fresh process and
includes the per-election setup, "warm" the median of the following ones, `n` 8, `L` 2). The
machine was shared with other work for part of the session, so treat a figure as good to about 10%.

| ν / θ | Native prove cold / warm | WASM prove cold / warm | WASM memory | Proof | Native verify |
|---|---|---|---|---|---|
| 5 / 3 | 194 ms / 173 ms | 380 ms / 307 ms | 70.6 MB | 403 to 405 KB | 7.1 ms |
| 16 / 9 | 581 ms / 575 ms | 1,083 ms / 969 ms | 166.7 MB | 417 to 420 KB | 10.6 ms |

The WASM figures are inside the browser budget, 15 s cold and 1 GiB (`WASM_BENCH_MAX_MEM_BYTES`), by
a wide margin. Native prove includes the commitment check of every warden.

Admitted ballots per second per core, from those times: the hub verifies the proof (141 per second at
ν = 5, 94 at ν = 16); a warden verifies it and runs the custody check, 1.23 ms (120 per second at
ν = 5, 85 at ν = 16). The custody check does not grow with ν, a warden opens only its own slot.

End to end (`crates/e2e/tests/bench.rs`, an ignored test: `cargo test --release -p e2e --test bench --
--ignored --nocapture`), a hub and ν warden nodes in one process on 32 threads, 1000 proved ballots
of weight 1 admitted in batches of 50, close request to `Finished` with the result decoded:

| ν / θ | Close to result |
|---|---|
| 5 / 3 | 0.72 to 0.82 s |
| 16 / 9 | 1.60 to 1.66 s |

The hub's tick is 200 ms and the test polls every 100 ms, so the figures carry up to a few hundred
milliseconds of timer granularity.

Complaint proofs, `complaint-bench` (P16, median of 3, one proof each):

| Kind | Prove, 1 thread / 32 threads | Verify | Proof | Peak RSS |
|---|---|---|---|---|
| seed claim | 0.889 s / 0.198 s | 19 ms | 1.30 MB | 0.57 GB |
| malformed claim | 0.885 s / 0.194 s | 20 ms | 1.30 MB | 0.57 GB |

Verification time is unpatched. The batch-stark verifier infers each instance's quotient degree
on every proof, which is most of the verification time of these statements. The upstream pull
request text that caches it at setup is `crates/circuit/UPSTREAM-p3-batch-stark.md` (also
`docs/upstream/p3-batch-stark-cached-quotient-degrees.md`); once it is merged and the dependency
is bumped, verification should take about 2 to 3 ms. Proofs are byte-identical either way.

## Running it

You need Rust 1.99.1 (from `rust-toolchain.toml`, with the `wasm32-unknown-unknown` target),
and Node 22 for the WASM harness. The wardens crates are fetched from GitHub at the pinned rev.

```sh
cargo test --release --workspace        # every test; release is required for proving tests
cargo test --release -p e2e -- --nocapture   # the end-to-end run, with its timings
scripts/wasm-kat.sh                     # lattice known answers under wasm32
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
| `wardens-hub-verified` | `StarkValidator` for every election, `WardensComplaintVerifier` | `--policy-dir`, `--policy-rescan-secs`, `--max-quarantine`, `--max-held-per-warden`, `--max-unproven-nacks`, `--silent-batches`, `--max-rejected-per-voter` and the verified timers: `--ready-deadline-secs`, `--max-tally-deadline-secs`, `--quarantine-timeout-secs`, `--nack-grace-secs`, `--reconnect-grace-secs`, `--progress-stall-secs` |
| `warden-verified` | its own `StarkValidator`, `WardensComplaintProver`, `WardensComplaintVerifier` | `run`: `--policy-dir`, `--policy-rescan-secs`, `--proving-slots`, `--max-tally-deadline-secs`, `--progress-interval-secs`; `policy --file F` checks a policy file and prints what it commits to, its ballot rules digest included |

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
`FLAG_VERIFIED`. The hub creates, and a warden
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
at admission. A warden's complaint proofs, of every election it serves, share one budget of
`--proving-slots` (default: one per core while each gets 0.6 GiB free); a complaint proof takes one
slot (about 0.6 GB). Set `tally_deadline` from the
residual bound under [Proven complaints](#proven-complaints).

## Known limits and follow-ups

- Proof size. A proof is about 0.4 MB. Each FRI query opens a full row
  of every table, so size follows total width and query count. The hub stores and checks every
  proof, so this costs bandwidth and disk, not correctness.
- Table heights. T_ntt has 128 rows up to ν = 7, 256 up to 14 and 512 above; T_prod has 128 rows
  up to ν = 8 and 256 above. Those are where the cost steps up (see Measured numbers).
- Lanes. T_prod's width grows with the number of lanes, and the statement is built and measured
  for at most six, so policies with seven or eight are refused.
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
