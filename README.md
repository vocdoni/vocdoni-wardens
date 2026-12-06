# vocdoni-wardens

A Rust proof of concept of **masked Shamir wardens**: a way to count encrypted votes with a
committee, built only on cryptography that is expected to resist quantum computers. Each voter
splits every ballot field into shares, one per committee member (a *warden*), and encrypts each
share so that only its warden can open it. After the vote closes, each warden adds up its shares and
publishes one sum. A threshold of those sums gives the tally, and no individual ballot is ever
decrypted.

The wardens also store the ballots and sign for them, so the same committee works as the
data-availability layer for the election. This repository measures what all of that costs when it
runs end to end. It is a standalone building block: any voting protocol can use it as its
threshold tallying and data-availability layer.

It is a proof of concept. It runs on localhost without TLS, it ships no ballot validity or tally
proof of its own (a [verified election](#verified-mode) plugs them in), and it assumes honest
wardens (a verified election still trusts a quorum of them for liveness, and trusts them for
ballot validity unless the verifier audits the ballot proofs). Do not use it for a real election.

## How it works

### The idea in one example

Take three wardens and a threshold of two. A *warden* is a server that holds one share of every
ballot. Ana wants to vote 1 on a yes/no question. She picks a random line that crosses the y-axis at
her vote, say `1 + 5x`, and gives each warden one point of it: 6 to warden 1, 11 to warden 2, 16 to
warden 3. Ben and Cleo do the same with their own lines.

| Voter | Vote | Random line | Warden 1 gets | Warden 2 gets | Warden 3 gets |
|---|---|---|---|---|---|
| Ana | 1 | `1 + 5x` | 6 | 11 | 16 |
| Ben | 0 | `0 + 2x` | 2 | 4 | 6 |
| Cleo | 1 | `1 + 7x` | 8 | 15 | 22 |
| Sum | 2 | `2 + 14x` | 16 | 30 | 44 |

One share reveals nothing. Warden 1 holds 6 from Ana, and that fits a vote of 1 with slope 5 just
as well as a vote of 0 with slope 6. Two shares give the line away, so two wardens together could
read Ana's vote. That is the trust assumption: fewer wardens than the threshold never pool what
they hold.

The wardens never combine shares of a single ballot. Each warden adds up the shares it got from
all voters and publishes only that sum: 16, 30 and 44. Adding lines gives another line, `2 + 14x`,
and its value at zero is the sum of the votes. Any two of the published sums are enough to find it:
the line through (1, 16) and (2, 30) crosses zero at 2. The third sum, 44, lies on the same line,
which is how a wrong sum gets noticed.

```mermaid
flowchart LR
    A["Ana: vote 1, line 1 + 5x"]
    A -->|share 6| W1[warden 1]
    A -->|share 11| W2[warden 2]
    A -->|share 16| W3[warden 3]
    W1 -->|sum 16| T["tally: 2"]
    W2 -->|sum 30| T
    W3 -.->|sum 44, cross-check| T
```

The real system is the same thing with bigger numbers:

- The *committee* is the set of ν (nu) wardens that the organizer names for one election.
- The *threshold* θ (theta) is the number of warden sums needed to compute the tally. Voters use a
  polynomial of degree θ − 1 instead of a line, so fewer than θ wardens learn nothing about a vote.
- The arithmetic is modulo a 64-bit prime (Goldilocks), so a single share is a uniformly random
  number.
- A ballot has up to 16 fields, and each field is shared separately.
- Each share is encrypted for its warden. The voter uses the warden's ML-KEM-768 public key to
  derive a one-time mask and adds the mask to the share. The ν masked shares of one ballot, with
  the data each warden needs to remove its mask, form one *package*.

Concretely, a voter and a warden share a 32-byte key `K_i` (from the ML-KEM-768 encapsulation) and
a ballot context `ctx = H("ballot-ctx", eid || voter_id || nonce)`, a 32-byte Blake3 hash. Each
warden gets one stream `X_i = SHAKE256(0x76 0x02 0x04 i || K_i || ctx)`, with `i` the warden index;
the input is always 68 bytes. The stream is read in 136-byte blocks (the SHAKE256 rate), and the
last 8 bytes of each block are discarded so no value straddles two blocks:

- block 0, bytes `0..32`: the commitment `h_i`;
- block 0, bytes `32..128`: mask fields 0 to 5;
- block `b >= 1`, bytes `0..128`: mask fields `6 + 8(b-1)` onwards, eight per block.

Each mask field is 16 bytes read as a little-endian number and reduced modulo the prime. Up to 6
fields cost one Keccak permutation per warden, up to 14 two and 16 three. Separate mask and
commitment hashes would cost two up to 8 fields and four from 9, and a ballot proof has to show
every permutation. `h_i` binds `K_i` only, not the shares: a warden recomputes `X_i` from the
decapsulated key, accepts if `h_i` matches in constant time, and subtracts the masks. `h_i` is a
256-bit tag: 128-bit collision binding classically, about 2^85 quantum collision queries, as in
version 2.

Packages carry version 3. A warden or the hub rejects a version 1 or 2 package outright; there is
no migration, because the mask and commitment formats changed. See the
[upgrade note](#running-the-hub-and-wardens-by-hand).

### The parties

- The organizer creates the election and may close it early.
- Voters build packages. A *sequencer* collects them and submits them in batches.
- The *hub* is a relay with a database. It passes messages between everyone else and the wardens,
  and it keeps the ordered log of batches. It holds no decryption key, no share and no mask.
- The wardens store every batch, sign for it, and later publish their sums. Each warden's identity
  is an SLH-DSA signing key.
- A verifier is anyone who re-checks the election afterwards.

Voters, sequencers, verifiers and wardens all load the list of trusted warden keys from a local
file. They never take it from the hub.

### One election, step by step

```mermaid
sequenceDiagram
    participant O as Organizer
    participant S as Voters + sequencer
    participant H as Hub
    participant W as Wardens
    participant V as Verifier
    Note over O,W: 1. Key ceremony
    O->>H: signed election params
    H->>W: key request
    W-->>H: signed ML-KEM key
    Note over S,W: 2. Voting, once per batch
    S->>H: batch of packages
    H->>W: custody offer
    W-->>H: custody ack
    H-->>S: certificate
    Note over O,W: 3. Close
    O->>H: close, or end time
    H->>W: final manifest
    W-->>H: exclusion report
    H->>W: exclusion set
    Note over H,W: 4. Tally
    W-->>H: partial sum or abstain
    H->>W: Finished
    Note over W: destroy seed
    Note over H,V: 5. Verification
    V->>H: fetch log and result
    Note over V: verify_election
```

1. **Key ceremony.** The organizer signs the election parameters: the committee, θ, the quorum q,
   the number of ballot fields `nf`, the census root and the start and end times. The hub accepts
   them only if every committee warden is connected (`CommitteeNotConnected` otherwise). Each
   warden draws a random seed, stores it in `secrets/`, derives a fresh ML-KEM-768 key for this
   election from it, and signs the public half. When all ν signed keys are in, the election is
   `Ready`. Voters check every key signature against their local trusted list before they build a
   ballot.

2. **Voting.** The voter builds a package and signs it with ML-DSA. The sequencer submits packages
   in batches. The hub checks each one (voter in the census, signature valid, no duplicate) and
   offers the batch to all wardens. A warden writes the batch to disk and returns a *custody ack*:
   an SLH-DSA signature that says "I hold this batch". The ack covers the election, the batch
   number, the previous log head and the batch digest `D_b`. The *quorum* q is the number of acks
   the hub needs before it appends the batch to the log. Those q acks form the batch's
   *certificate*, which goes back to the sequencer as proof that the batch is stored. After
   acking, each warden tries to open its share of every package and notes which ones fail. A voter
   may vote again; the last package in the log wins. A verified election hides that: its
   packages carry fresh handles and are admitted in clocked epochs (see
   [Hidden revotes](#hidden-revotes)).

3. **Close.** The election closes when the organizer asks or when the end time passes. If a batch
   is still collecting acks, the close waits for it to finish. The hub stores the *final manifest*
   (the number of batches and the log head) and sends it to the wardens. Each warden makes sure it
   holds the whole log, then sends a signed report listing the packages it cannot open. The hub
   joins the reports into the *exclusion set* and freezes it. The *counted set* is each voter's
   last package, minus the exclusion set. A voter whose last package is excluded counts nothing;
   no earlier package is restored.

4. **Tally.** Each warden publishes exactly one signed message. If it can open every package in
   the counted set, it adds up its shares per field and publishes the result: its *partial sum*.
   If even one counted package is missing or does not open, it publishes an *abstain* instead. A
   sum over fewer packages would be wrong, so the warden sits out. When the hub has θ partial
   sums it waits a short grace period for more, then interpolates the tally from the θ sums with
   the lowest warden indices. With more than θ sums it checks that the extra ones lie on the same
   polynomial and marks the result `Consistent`. With exactly θ there is nothing to compare, and
   the result is marked `Unchecked`. If the sums disagree, no tally is published.

5. **Cleanup and verification.** When a warden learns that the election has finished or failed,
   it destroys its seed, so the shares can never be opened again. Anyone can then re-check the
   key set, the log chain, the certificates, the exclusion set and the tally with
   `wardens_sdk::verify_election` and a local trusted warden list. That check does not download
   the packages. `verify_certificate_offline` checks the bytes of one batch against its
   certificate. A verified election changes steps 3 to 5; see [Verified tally](#verified-tally).

### Verified mode

An election whose signed params carry `FLAG_VERIFIED` (`ElectionSpec { verified: true, .. }`)
needs a ballot validity proof on every ballot, checked by an injected `BallotValidator`. This
repository ships none; a proof system such as the ballot STARK implements the trait. The flag is
part of the params digest, so the hub cannot drop it. Elections without the flag behave as
described above.

- The hub refuses to create a verified election unless it has a validator (`InvalidParams`). It
  rejects a ballot without a proof, or with one over 8 MiB, as `InvalidProof`, and keeps every
  admitted proof next to its package.
- The custody offer and every catch-up batch (`GET /batches/{n}`) carry the proofs. Before a
  warden acks, it checks that it has a validator, that every package parses for this election
  with a `(handle, nonce)` unique in the batch, and that every proof verifies. Otherwise it
  stores nothing and answers the offer with `BatchRejected` and the reason instead of an ack.
  Catch-up applies the same checks before it stores a batch. A warden started without a validator
  (the `warden` binary has no option for one) therefore never acks a verified batch.
- In every election a warden also refuses, on custody and on catch-up, a batch holding a package
  digest or a `(handle, nonce)` that repeats inside it or is already in its stored log, pending
  or committed. Otherwise a hub could replay a voter's earlier package, with its valid proof,
  after a re-vote and so revert the vote. The hub refuses the same at admission, and
  `verify_verified_election` rejects a log with a repeat.
- Bad ciphertexts are resolved at admission, during voting (see
  [Verified tally](#verified-tally)): a warden that cannot open a package NACKs it at custody, the
  hub holds it in quarantine and logs the rest of the batch at once, and a valid complaint, a
  zero-knowledge proof by that warden that its share does not open, rejects it for good. An
  honest package has no valid complaint, so no warden, and no group of wardens, can reject or
  exclude it; a voter who sends bad ciphertexts only gets its own ballot rejected.
- Batches are capped by bytes, not by count; see [Limits](#limits). `Sequencer::submit_batches`
  splits a verified batch to fit.
- Revotes are hidden; see [Hidden revotes](#hidden-revotes). There is no separate mode: every
  verified election works this way.

### Hidden revotes

The claim, and the only one: someone who watched you vote, or to whom you showed your ballot,
cannot tell from the public record whether you voted again later, so a ballot you show is not
proof of your final vote. It holds if the hub does not help them, you keep your enrolment
secret and login, and you get a private moment to vote again before the close. It is not
coercion resistance or receipt-freeness. Design: `docs/specs/2026-12-06-hidden-revotes-design.md`.
What counts is each voter's last logged ballot by the hub's private intake order, unless it is in
the exclusion set (then that voter counts nothing); the hub proves which entries those are
without saying whose they are, and the wardens' sums count exactly them.

The claim does not cover (RH5):

- A vote encoding that marks the voter: a rare weight, an unusual value in a field, or the
  signature lanes of a credential that only some voters have make a ballot recognisable in the
  tally of a small election; keep fields and weights uniform.
- A ballot cast in the last epoch: nothing follows it, so a coercer who sees it logged at the
  end knows no later ballot replaced it. Revote early enough for at least one later epoch.
- Handing over the enrolment secret or the CSP login: whoever holds `sk_v` can revote for you.
- Network observers: the epochs hide who submitted among the submissions of one epoch, not that
  your device talked to the hub; use a relay or mixnet if that matters.
- The hub: it sees every opening and intake order and knows which ballot of yours counts. It is
  trusted not to tell (and to order your ballots as received).
- Theta colluding wardens: they can rebuild every flag `F_k(0) = b_k`, so they learn which
  entries count (not whose they are without the hub), and of course the per-ballot shares.
- A `SelectionProver` that ignores `SelectionWitness::cancel`: it keeps the witness (openings,
  `seq_k`, flag keys) and its copy of the election key in memory until it returns, even after
  the key file is destroyed.

- **Identifiers.** A voter keeps a random 32-byte enrolment secret `sk_v` (`EnrolledVoter`),
  never sent anywhere. Its census id is `voter_id = SHAKE256(76 02 08 00 || sk_v)[0..32]`, which
  the CSP certifies as today. Each ballot carries a fresh handle `t = SHAKE256(76 02 07 00 ||
  eid || voter_id || rho)[0..32]` with 32 random bytes `rho`, instead of the voter id: package
  v4 is v3 with `t` in that field and `ctx = ballot_ctx(eid, t, nonce)`; v3 is refused. Outside
  verified elections the field holds the voter id and the voter signs the envelope as before.
- **Envelope.** A verified envelope carries the handle opening `(voter_id, rho)` and no voter
  key or signature (the ballot proof shows the credential and `sk_v`). The hub checks that the
  opening gives `t` and that `voter_id` is in the census or the dummy list, keeps the opening in
  its `openings` table in the same transaction as the package, sealed (see Secrets at rest), and
  never serves or logs it.
- **Census and dummies.** The params fix the census and a public, sorted dummy list
  (`dummy_root = H("dummies", m || ids)`) with `epoch_secs`, `dummies_min..dummies_max`,
  `max_epoch_intake` and `min_selected` (`RevoteParams`, signed with the params). The organizer
  hands the hub each dummy's secret material in `CreateElection.dummies`; the hub derives the
  ids, checks them against `dummy_root` and refuses a dummy that is also in the census.
  `GET /census` serves both lists. After the key ceremony, before `Ready`, the hub proves one
  ballot per dummy identity and runs it through admission (nothing is logged); an identity that
  gives none fails the election (`DummiesUnprovable`). A verified election also needs
  `nu >= 3 theta - 2` (2 theta - 1 sums at the tally with theta - 1 wardens withholding): the
  hub refuses it at creation and a warden at the key ceremony (`ParamsError::LivenessMargin`),
  and the hub needs a `DummyProver`.
- **Epochs.** From `start`, every `epoch_secs` the hub ends an epoch, whether or not anyone
  submitted (B5). First it needs that epoch's dummy ballots: a uniformly random number in
  `dummies_min..=dummies_max`, drawn once from private randomness, each for a uniformly drawn
  dummy voter, proved by the injected `DummyProver` and admitted like any ballot. Until all of
  them are admitted the epoch is held: nothing is offered, the submissions wait, and the
  missing ones are proved again (R3; a hub without a prover or whose sealed dummy secrets do
  not open offers nothing). Then it takes the epoch's submissions: all of them if they fit in
  `max_epoch_intake + dummies_max` minus the drawn dummies, else a uniformly random set that
  fills that room, whoever sent what (the rest waits for the next epoch), so a full epoch always
  holds `max_epoch_intake + dummies_max` ballots and dummies (a multi-package submission can
  leave it a little short). With the held packages due again and the dummies, it puts them
  all in a uniformly random order, cuts that into batches by count and bytes, and offers them
  one after another. Every
  submission of the epoch is answered when the last batch is done, in one shape: the batches
  holding its packages (`BatchCommittedResponse.batches`, each with its certificate, log head
  and slot digests), the held and the refused ones. What an observer learns about one epoch is
  its real submissions plus that noise, not whether a given voter submitted.
- **Noise per epoch.** Each epoch adds a uniform number of dummies in `dummies_min..=dummies_max`
  (`dummies_max > dummies_min` is required): an observer who knows an epoch had `n` or `n + 1`
  real submissions tells them apart with advantage at most `1 / (dummies_max - dummies_min + 1)`
  per epoch, and the queue's `Busy` threshold carries the same noise. This holds for a full
  epoch too: a census member who keeps the intake filled sees how many of its own packages were
  taken, which is the room minus other ballots minus the drawn dummies, the same noise.
- **Bounds.** The queue of submissions waiting for their epoch holds at most 16 epochs' intake
  plus `dummies_max` places, and the epoch's drawn dummies take their places in it (R2), so
  `Busy` comes with the same noise as the batch sizes. The same envelope sent again while it
  waits is refused at once (`DuplicatePackage`; it says nothing about anyone else); the SDK's
  `Sequencer` then polls `GET /packages` until 30 s past the first epoch boundary after it sent
  the batch. The check is by package digest, so it relies on a ballot proof binding the package
  bytes (a ballot statement property). Put a per-connection rate limit in front of the hub (a
  reverse proxy) so one client cannot fill the queue. What remains visible is the queue being full, for everyone at once. The census and the
  dummy list together hold at most 2^20 ids.
- **Capacity (H1).** An election logs at most 2^16 entries (logged ballots, dummies and held
  packages counted, R6), and the params must make that unreachable: `(ceil((end - start) /
  epoch_secs) + 64) x (max_epoch_intake + dummies_max) <= 65,536`, the 64 epochs covering the
  close (the queue flush and the re-admissions). A one-day election of 30 s epochs (2,880
  epochs) therefore takes at most 22 entries per epoch, for example an intake of 14 with 2..8
  dummies; a one-hour election of 60 s epochs takes 528. A hub whose close can wait longer
  than 64 epochs (`tally_deadline` over `epoch_secs`) also counts `dummies_max` for each epoch
  past them and refuses at creation params that do not fit (L7); the one-day example still fits
  a 1 h `tally_deadline`. A flood can only fill each epoch's intake; it can never end revoting.
  Should the cap still be reached, an epoch whose drawn dummies no longer fit offers nothing at
  all, re-admissions included, and a submission that does not fit is refused (`DuplicatePackage`, the one code of every history refusal).
- **No per-voter state.** Nothing at admission depends on other packages of the same voter: no
  revote cap, no rejection cap, no per-voter quarantine rule. Checks that depend only on the
  request (format, opening, rolls, proof) are answered at once; every refusal that depends on
  history (a digest or `(t, nonce)` already logged, held, or earlier in the epoch) is
  `DuplicatePackage`, at the end of the epoch. `GET /packages/{digest}` answers about that
  digest only, and a package still waiting for its epoch is `Unknown`.
- **Intake order (R1).** Each package gets a private sequence number `seq_k` when the hub takes
  it in (monotonic across restarts), stored only in its sealed opening record. A voter's last
  ballot is the one with the highest `seq_k`, also when a held package is logged after the
  voter's later one; no position in the log says anything about it, and there are no hold
  markers: a held package leaves its batch. The trade-off: the order of one voter's ballots is
  the hub's word, as the hub already sees the openings. A dishonest hub could count a voter's
  earlier ballot instead of the last; it cannot count a ballot the voter did not send, count two
  for one voter, or count an excluded or dummy entry, and the wardens check that.
- **Flag keys.** At the key ceremony the hub encapsulates to each warden's election key, derives
  `Kf_i = SHAKE256(76 02 0D i || ss_i || eid)[0..32]` and pushes the encapsulation with its tag
  `hf_i = SHAKE256(76 02 0B i || Kf_i)[0..32]`. The warden decapsulates, checks the tag in
  constant time and answers with a signed `FlagKeyAck`; the election is `Ready` only when every
  warden acked, and `GET /elections/{id}` serves the acks. The hub keeps `Kf_i` (sealed) for the
  selection; a warden stores only the encapsulation, so its `Kf_i` goes with its seed.
- **Zero packages (RC1).** Once every key is in, the hub sends each warden the key set
  (`ZeroDeal`). Each warden deals once, through an injected `ZeroProver`, a package v4 under the
  handle `t_d = SHAKE256(76 02 0C 00 || eid || d)[0..32]` that shares 0 in every lane with a
  polynomial of degree at most 2(theta - 1), with a zero proof, and signs it (`ZeroPackage`, tag
  `zero-package`). The hub checks the signature and the proof (`ZeroVerifier`) and keeps the
  first one per dealer; the election is `Ready` only with all nu, and `GET /zero-packages/{dealer}`
  serves them. A warden that cannot open one complains at the close as for a ballot, so it
  leaves the zero set with X; the freeze needs at least theta valid ones. A warden refuses a
  freeze, or a zero package list, holding a package in its name it did not deal.
- **Selection (RC2).** After X is frozen the hub runs the injected `SelectionProver` over every
  logged entry `k` (log order): public inputs the entries' handles and whether each is in X, the
  sorted census and dummy lists and the flag tags; private inputs every opening with its
  `seq_k`, every `Kf_i` and a fresh seed. It proves `b_k = last_k(voter_id, seq_k) x (1 -
  dummy_k)` (RM1: X plays no part; the tally skips the entries in X) and publishes, per entry
  and warden, the masked flag `f~_{k,i} = F_k(i) + pad_i(k)` with `F_k(0) = b_k`, `F_k` of
  degree below theta and `pad_i(k)` from `Kf_i` (`SHAKE256(76 02 0A i || Kf_i || k/8)`, eight
  128-bit chunks reduced mod p), with `n_selected` the sum of `b_k` over the entries outside X,
  and the proof (`GET /selection`, up to 512 MiB of proof, served as stored). Before storing
  anything the hub checks the output with its own `SelectionVerifier` over a statement rebuilt
  from its tables; a prover error or a refused output is retried with backoff, and a prover
  still running at `selection_deadline` (30 min) is cancelled (it must poll
  `SelectionWitness::cancel`; its witness is then dropped and zeroized) as the election fails as
  `SelectionFailed`; so is a selection whose `Tallying` time the hub lost. With `n_selected < min_selected` it publishes nothing and the election
  fails (`BelowMinSelected`). A hub restart resumes the selection while time remains. Fewer
  than theta wardens learn nothing about any `b_k`: their flags are masked by their own pads
  and a degree-(theta - 1) polynomial.
- **Secrets at rest (R4).** Openings with their `seq_k`, the dummies' secret material and the
  flag keys are sealed (XChaCha20-Poly1305 from RustCrypto `chacha20poly1305`, a random nonce
  per row and the row as associated data) under a
  per-election key in `<data_dir>/secrets/<election_id>.key` (mode 0600, fsynced before
  anything is sealed under it). `hub.db` and its WAL never hold them in the clear.
- **Deletion.** The transaction that makes an election `Finished` or `Failed` deletes the sealed
  rows (B16), the hub's database zeroes freed pages, then the hub overwrites and unlinks the
  election key and truncates the WAL (`wal_checkpoint(TRUNCATE)`, retried while busy); a key
  left by a crash is removed at the next start. A warden drops its flag-key row with its seed.
- **Pending submissions.** A submission waiting for its epoch lives in the hub's memory only: a
  hub restart drops it and the client's request fails. `Sequencer::submit_batch` resends it,
  and a package that did make it is found by `GET /packages/{digest}`, so nothing is lost or
  doubled.

**Running it.** The census and the dummy list are public (`GET /census`, roots in the signed
params), so anyone can check eligibility counts; a dummy's ballots look like anyone's in the
log, as every ballot shows a fresh handle and never an id. A voter's `sk_v` stays on the voter's
device (`EnrolledVoter::save` / `load` keep it in a 0600 file): with it the ballot proof shows
the CSP credential over `voter_id` and knowledge of `sk_v`, so neither the hub nor the CSP can
ballot in the voter's name without it. Rules for whoever runs the hub as a service: put a
per-connection rate limit in front (R2); never serve, log or back up the openings, the
intake sequence or the election keys (`<data_dir>/secrets`), and keep backups of `hub.db` away
from the key files, since the sealed rows open with them; give voters a moment to vote again
before the close. Costs at the close: the flags are `8 x entries x nu` bytes (8 MiB at 2^16
entries and nu = 16), one zero package per warden, the selection proof (up to 512 MiB, from
the injected prover), and 2 theta - 1 proven sums instead of theta. Limits: 2^16 entries per
election (logged ballots, dummies and held packages), 2^20 ids in the census and dummy list
together, `16 x max_epoch_intake` submissions waiting.

### Verified tally

A verified election also proves its exclusions and its tally. No partial sum is released before
a quorum of wardens has agreed on what is counted, nothing is excluded without a complaint
proof, and no sum is used without a tally proof. This repository ships no proof system: a
prover and a verifier implement the `ComplaintProver` and `ComplaintVerifier` traits of
`wardens_protocol::complaint` and the `TallyProver` and `TallyVerifier` traits of
`wardens_protocol::tally_proof`. The hub refuses to create a verified election without a
`TallyVerifier` and a `ComplaintVerifier` (`InvalidParams`).

**Admission-time complaints.** Before it acks a verified batch, each warden opens every
package (in parallel) and checks `h_i`. If some do not open it acks nothing and answers with a
signed `CustodyNack` listing them. The hub moves each NACKed package to a quarantine
(persisted, per election, per package) and takes it out of the batch, or refuses it to the
submitter when the quarantine is full, and offers the batch again at once: an
honest package costs one more offer round (about 0.2 s at release speed: a ballot proof check
and a 120 ms signature per warden), not a timeout. The submitter's answer at the end of the
epoch lists the held and the refused packages (`BatchCommittedResponse.quarantined` and
`.refused`; a submission whose packages were all refused gets `AdmissionError::QuarantineFull`
per package). A NACK that holds nothing (its warden at `max_held_per_warden`, ignored, already
counted for this batch, or a NACK of a package offered again) leaves its package in, since q
others may still ack; only once the offer can no longer reach q are such packages taken out,
the most NACKed first and only until q is in reach again: a first-offer package is then held
and due at the next epoch (never refused), a package offered again stays
held and backs off. So one unloggable package never keeps an honest one of the same batch out.
An offer ends at once, with `InsufficientCustody`, when the members that acked plus the
connected ones that have not NACKed it are fewer than q, instead of waiting `ack_timeout`. A
member away for less than `reconnect_grace` (30 s) still counts, since a reconnect gets the
offer again; such an offer ends at `reconnect_grace` or `ack_timeout`, whichever comes first.
After q acks the hub waits until every connected warden whose NACK still counts has answered,
or `nack_grace` (10 s) has passed, so a warden still checking ballot proofs on a large batch is
not missed. A connected warden that leaves `silent_batches` (3) offers in a row unanswered by
their commit is flagged silent and not waited for; a signed answer to an offer within
`nack_grace` of its quorum (before or after its commit) clears the flag. One silent warden
costs at most 3 × 10 s per silent spell, where waiting on every batch would cap admission at one
48 MiB batch (about 32 ballots with 1.5 MB proofs) per 10 s. While a NACK keeps a package that
is offered again in, a flagged member is not counted as a possible ack, so the offer ends as
soon as q is out of reach. Whether q is still reachable is checked when a NACK or a tick
arrives, never before the first answers to an offer are read. The NACKing warden proves the
complaint in the background and uploads it; the hub checks it once, off the election worker on
a parallel pool, and a valid one rejects that package for good, and only that package (the hub
keeps that one complaint and its package, drops the ballot proof, and tells the committee with
`QuarantineResolved`, so the others stop proving it). A complaint that rejects a package while
it is offered again takes it out of that offer before any commit, so a package is never both
rejected and logged; one arriving after the commit makes it an exclusion at the freeze.

A held package without a valid complaint after `quarantine_timeout` (2 min) is offered again
inside the next epoch's batches, next to that epoch's submissions and dummies (at most
`max_epoch_intake` held packages per epoch, oldest first). It stays held until the transaction
that logs it. A package not logged backs off: it is offered again `quarantine_timeout` later,
doubling up to 16 times that (2, 4, 8, 16, then every 32 min). The close first ends the epoch in
progress, then waits until no package is held (it answers `Ready`, keeps the request across a
hub restart, and runs once the epochs that keep running have re-admitted every held package),
for at most `tally_deadline` from the close request or the scheduled end, whichever is earlier;
then it runs and logs those still held as an error. During that wait each unresolved package is
offered at most once per backoff step, ν × about 1.5 MB of hub egress each time. So a lying NACK
delays an honest ballot and keeps it out only if it is still held when the close runs at
`tally_deadline` after the close request.

Abuse is bounded per package and per warden, never per voter (B1, B2): holding, rejecting or
logging one package never touches another package of the same voter, and no voter is refused
for its rejected packages. A digest ever quarantined is a duplicate when sent again, so
resending a bad package costs no offer. Each rejection keeps the package (about 6 KB at ν = 5)
and one complaint proof (1.25 MB), about 1.26 MB of `hub.db`, and each costs its sender a NACK
round, a ballot proof and a complaint for the warden to prove; a global abuse budget and
sanctions outside the protocol bound it further. An election holds at most `max_quarantine`
(10,000) packages through NACKs; parked packages (taken out only when q was out of reach) are
outside that cap and every other, about 1.5 MB each with the ballot proof. One warden's NACKs
hold at most `max_held_per_warden` (1,000) packages not yet offered again. Only one NACK per
warden acts on a batch, across its offers. Each package re-admitted and logged with other
wardens' acks and no valid complaint gives its NACKing wardens a strike, and a valid complaint
of that warden arriving later (the package is then excluded at the freeze) reverses it. A
warden with `max_unproven_nacks` (8) unreversed strikes has its NACKs ignored until its proofs
bring it below that, so an honest warden only behind on proving during a flood gets its NACKs
back; one whose Ready or complaint failed its check has them ignored for good (both persisted).
`GET /packages/{digest}` tells a submitter what became of that package, once its epoch ended
(logged, quarantined with the NACKing indices, or rejected with the warden and its proof,
checkable with `verify_rejection`). `Sequencer::submit_batch` uses it when a retry finds packages
already there (after a timeout or a hub crash): if every package is there it returns the
verified certificates of the batches that logged them, with the held packages left out. If only some are, and each of those
is held, rejected, or logged at the batch and position the hub names (checked against the
verified log and that batch's packages), it drops them and sends the rest within the caller's
`RetryPolicy` (the resubmission costs no attempt), lists the held ones as left out and the
logged ones in `BatchCommittedResponse.already_logged`, and reports errors at the caller's
positions. Otherwise it returns `DuplicatePackage`.

**Complaint proving.** The warden proves complaints in the background, on up to
`complaint_threads` threads (default: one per core while each gets 0.6 GiB of `MemAvailable`, at
most 4 where that cannot be read; see "Sizing" under [Limits](#limits)), and stores each proof
and its digest in its database, so proofs survive a restart. A committed package that does not
open (only possible for a warden that missed its admission and caught up later) is proved the
same way. The prover gets the params, the warden index, the warden's `KemSeed`, its signed
encapsulation key `ek` from the key set, and the package's `ct_i`, `ctx` and `h_i`, and proves in
zero knowledge that decapsulating `ct_i` gives no key whose stream under `ctx` starts with `h_i`
(relation C1 of `docs/specs/2026-12-05-proven-complaints-design.md`). A prover error or panic on
one package is logged and retried with a backoff from `complaint_retry` (5 s) doubling up to 5
minutes; the other packages go on. Every logged package that does not open gets its complaint,
also when a later package might supersede it: a warden cannot know which. Every proved complaint is uploaded as soon as it exists, during voting too, a window of
8 at a time, each awaiting the hub's answer. The injected prover must pass the differential
tests against `ml-kem` and the malicious-prover suite of the design audit (L3, M4) before
release: a ciphertext on which circuit and `ml-kem` disagree would make one voter's package
unprovable.

**Ready messages.** At the close each warden lists the logged packages it cannot open (`L_i`). If
every complaint is already proved it signs its `Ready` at once: `(election, manifest_head,
batch_count, L_i)`, with `L_i` the sorted list of `(pkgDigest, H("complaint-proof", proof))`, 64
bytes per package. Otherwise it answers with a `Progress` (how many complaints remain) and repeats
it every `progress_interval` (10 s) until the Ready can be signed. The Ready travels alone; each
complaint proof is its own `Complaint` message (in chunks only if it is over 8 MiB), usually
uploaded during voting already, and the warden asks `GET /readys/{index}/status` which ones the
hub still lacks. The hub checks a Ready before it
loads anything: the signer is that committee member, an identical re-send is answered at once,
another Ready of the same warden is refused, then the signature, the manifest and that every
listed package is a logged package or a zero package. It checks each complaint once, against the signer's
`ek` and the logged package, and stores it by `(index, pkgDigest)`. A Ready counts once every
listed complaint is stored with the signed digest. A warden whose signed Ready or uploaded
complaint fails its check, for example one that lists an honest package, is refused for the rest
of the election. Ready messages and proofs are served by `GET /readys/{index}` and
`GET /complaints/{index}/{digest}`.

**Freeze certificate.** The freeze quorum is r = ⌊(ν + θ − 1) / 2⌋ + 1 (ν = 3, θ = 2: 3;
ν = 4, θ = 2: 3; ν = 5, θ = 3: 4; ν = 7, θ = 3: 5; ν = 7, θ = 4: 6). The hub freezes at once when
every committee member's Ready counts. After `report_timeout` it freezes with at least r once
every missing member is refused, silent (no Ready or complaint for `report_timeout` and no
progress whose `remaining` went down within `progress_stall`, 60 s), or disconnected for longer
than `reconnect_grace` (30 s) since its last message; a member whose count keeps going down is
waited for. At `ready_deadline` (30 min after the close) it freezes with at least r whatever the
progress. The freeze holds every Ready
that counts. The hub then proves the selection over that X (see [Hidden revotes](#hidden-revotes))
and sends every warden a `FreezeRequest` instead of the `ExclusionSet`: the final manifest, those
Ready messages, the exclusion set X = the union of their lists, the selection's proof digest,
flag-data digest and `n_selected`, and the zero set (every dealt zero package outside X). The
freeze a warden acks is `H("freeze", eid || batch_count || manifest_head || exclusion_digest ||
selection_digest || flag_digest || zero_set_digest || n_selected)`: one freeze, one sum. Each
warden checks that the manifest matches its own log, that at least r Ready messages of distinct
committee members are there, each signed and listing logged or zero packages only, that X is
exactly their union, that the zero set is its own copies of the dealt packages outside X (at
least theta, its own slot the package it dealt), that `n_selected >= min_selected`, and that the
selection served by `GET /selection` is the one named and its proof verifies with its own
`SelectionVerifier` over the entries of its own log, X, the census and dummy lists and the
signed flag tags; then, for each excluded package it did not list itself, it fetches one listed
complaint, checks it with its own `ComplaintVerifier` and drops it, trying the next listing if
one fails, four packages at a time (the keys come from the verified key set). One valid complaint
is what an exclusion needs; the hub checked every complaint and refused any warden with a bad
one. The warden then stores and signs one `FreezeAck`, but only if it can open every entry
outside X and every valid zero package, so every signer can sum. A different freeze later gets `ConflictingTallyInput` and the
warden publishes nothing more for that election. The hub collects r acks into a
`FreezeCertificate` and sends it on. A warden publishes its partial sum or abstain only after it
has checked r distinct valid signatures over one freeze: the freeze it acked, or, if it acked
none, the hub's freeze request, which it then checks in full and binds. So a warden that was
down, or that cannot open a counted package, still publishes under the certificate. Two
certificates over different freezes would share 2r − ν > θ − 1 signers, so at least one honest
warden would have acked both, which it never does. A hub that shows different freezes to
different wardens gets no certificate, nobody publishes, and the election ends
`Failed(TallyTimeout)`; it cannot even show two wardens two selections, as there is one
`GET /selection`. `GET /freeze` serves the freeze with the indices of its Ready messages;
clients fetch each Ready on its own.

**Tally proofs (v2).** A warden in a verified election needs a `TallyProver`; without one it
acks the freeze but publishes nothing, not even an abstain. Its sum is `S_i = Σ_{k ∉ X}
(f~_{k,i} − pad_i(k)) · (e_{k,i} − mask_k) + Σ_{d in Z} (z_{d,i} − mask_d)`: every logged entry
outside X weighted by its unmasked flag, plus the valid zero packages, which hide the degree-2
product from fewer than theta wardens. The prover gets the public inputs `TallyStatement { params,
index, freeze_digest, entries, zero_entries, flag_tag }`, each entry `(k, ctx, e_i, h_i, f~_{k,i})`
and each zero entry `(d, nonce, ctx, e_i, h_i)`, and as private inputs the keys `K` of both and
`Kf_i`. It proves that each `h` starts the stream keyed by its `K`, that `Kf_i` gives `hf_i`,
that the zero entries come from theta..=nu distinct dealers with `ctx = ballot_ctx(eid,
zero_handle(eid, d), nonce)`, and that the sums are the formula above. The warden sends a `ProvenPartial`: its sums signed under the tag
`partial-proven`, over the freeze digest and the digest of the proof, together with the proof.
The hub rebuilds every entry from its own log and stored selection and checks the proof before
it counts the sum. The flags double the degree, so the tally interpolates from 2 theta − 1 sums
(`ElectionParams::tally_points`) and checks any further ones. A partial whose proof is missing or
fails, or a plain partial, is recorded in `rejected_partials` and counts as absent; with fewer
than 2 theta − 1 accepted sums the election fails at `tally_deadline`. An abstain carries no
proof, and it is not a zero share.

**Verification.** `verify_verified_election` (or `verify_verified_election_data` on fetched
data) takes `Verifiers { tally, complaints, selection, zero, validator }`. On top of
`verify_election` it downloads every logged package and recomputes each package digest and each
`D_b`, checks the census and dummy lists against their roots and that no id is in both (as
every warden does), every zero package (one per
dealer, signed, its zero proof), the freeze request as a warden does (at least r valid Ready
messages, X their union, the zero set, `n_selected >= min_selected`), the selection proof over
the log it rebuilt, the quorum certificate over that freeze, and one valid complaint for every
excluded package, which is what "excluded by a valid complaint" needs (the rule that every
complaint of a Ready is valid stays a warden rule). `fetch_verified_election_data` authenticates
the key set, the log and the manifest against the trusted list (and the 2^16 entry cap) before
it follows them, fetches the zero packages one by one, and fetches that one proof per excluded
package, checks it and drops it, eight at a time in parallel, so no proof set is held; the
record of those checks (`CheckedComplaints`) only counts for the same election, manifest,
exclusion set and verifier. It rejects a log in which a package digest or `(handle, nonce)` repeats, allows one
partial or abstain per index, checks the proven signature and the tally proof v2 of every
published partial against entries and flags it builds itself, interpolates from 2 theta − 1 sums
and bounds each field by `max_value x n_selected`. `verify_election` refuses a verified election
(`TallyVerifierRequired`).

Ballot validity and eligibility are a separate matter. Without an audit they rest on the
wardens' checks: every custody certificate and the freeze certificate then hold at least one
honest warden that ran the validator, as long as fewer than q wardens are dishonest. With all
wardens and the hub colluding, stuffed ballots would pass. Given a `BallotValidator`, the
verification removes that trust: it fetches every logged package's ballot proof
(`GET /batches/{n}`) and checks each, and a missing proof is an error.

**Voter check.** `verify_ballot_included(trusted, expected_params, receipt_digest, data,
verifiers)` answers "my ballot is in the tally input" from data served by the hub or any mirror,
without the handle opening. `expected_params` are the params the ballot was built under. It runs
every check above, then finds the receipt's package in the log: `Included` (logged, outside X,
with the verified tally), `Excluded` (a warden proved it unopenable with a valid complaint) or
`NotFound`. `Included` does not say whether the ballot counts: that depends on later ballots of
the same voter, which is exactly what nobody else may see; the selection proof shows that each
voter's last included ballot counts. The data comes from `GET /freeze`, `GET /selection`,
`GET /zero-packages/{dealer}`, `GET /complaints/{index}/{digest}`, `GET /batches/{n}/packages` and
`GET /tally-proofs/{index}` besides the usual routes (`fetch_verified_election_data`).

What a verified election still trusts:

- Liveness. The hub can stall. The freeze needs r Ready messages and then r acks before
  `tally_deadline`. Because the hub waits for every connected warden that still reports progress,
  every honest Ready is in the freeze unless it misses `ready_deadline`; then ν − r wardens may
  fail to ack (down, or withholding) and the certificate still forms (ν = 4, θ = 2: one; ν = 5,
  θ = 3: one; ν = 7, θ = 3: two; ν = 9, θ = 5: two). So θ − 1 colluding wardens can block every
  freeze (they cannot break privacy) unless ν ≥ 3(θ − 1) + 1 (θ = 2: ν ≥ 4; θ = 3: ν ≥ 7). A
  verified election needs ν ≥ 3θ − 2, which is the same bound (see [Hidden revotes](#hidden-revotes)):
  the hub refuses to create one below it, and a warden refuses its key ceremony. An honest warden that misses
  `ready_deadline` (still proving) cannot ack when one of its unopenable packages stays counted,
  and then counts against that margin; see "Sizing" under [Limits](#limits).
- A late option on a bad ballot. A voter that sends a bad ciphertext on purpose, together with
  the warden it targets (which can leave its complaint out) or with the hub (which decides which
  Ready messages arrive before the freeze), decides after the close whether its own package
  counts. Only that deliberately malformed ballot is affected, and nobody below θ knows the tally
  at that point.
- Eligibility. The CSP decides who may vote. Without a ballot proof the hub can add packages
  under any voter id; in a verified election whose validator proves the CSP credential (the
  ballot STARK does) it can add or replace a package only for a voter whose credential it holds
  (see the table below).
- Ballot validity, unless the verifier passes a `BallotValidator` (see Verification above).
- The proof systems. A false complaint censors one ballot, so complaint soundness rests on the
  injected proof system (for the ballot STARK's P16 profile about 100 bits conjectured, 60
  proven). The complaint witness is the warden's decapsulation key, proved on statements a voter
  chooses, so the prover must be zero-knowledge per proof with hedged randomness (rulings C3).
- Honest key generation for the decryption failure rate. A warden whose secret and error
  coefficients are all ±2 still passes the complaint relation and raises the decryption failure
  of an honest ciphertext to about 2^-42 (2^-165 for an honestly generated key), so it can get
  random honest ballots excluded with that probability per ballot, not targeted ones (ruling C6).

What it no longer trusts: wardens for exclusions. An honest ballot has no valid complaint, so no
set of wardens can reject or exclude it, and malicious voters can only get their own ballots
rejected. A bad package is resolved during voting: NACKed at custody, proved, uploaded, checked
once by the hub and rejected, while honest packages are logged without waiting; it costs the
close nothing. What reaches the close is the residual: every bad final package logged without a
proof of its targeted warden at the close. That is a package logged while the warden was offline
at its admission (it proves it after catching up), one it NACKed when its NACKs no longer held
(at `max_held_per_warden`, ignored after strikes, or after `nack_grace` because it was slow),
and one re-admitted after `quarantine_timeout` because its proving was behind. Only a residual
larger than the targeted wardens can prove by `ready_deadline`, aimed at the same ν − r + 1
wardens, fails the election (see "Sizing" under [Limits](#limits) for the number). A Byzantine warden can still keep the hub waiting until
`ready_deadline` by lowering its progress count slowly; it cannot keep any honest Ready out.

### Election states

```mermaid
stateDiagram-v2
    state "Failed(CeremonyTimeout)" as FC
    state "Failed(TallyTimeout)" as FT
    state "Failed(Inconsistent)" as FI
    state "Failed(SelectionFailed / BelowMinSelected)" as FS
    [*] --> KeyCeremony: election created
    KeyCeremony --> Ready: all ν keys in (verified: and flag acks, zero packages)
    KeyCeremony --> FC: ceremony_timeout
    Ready --> Closing: close or end time
    Closing --> Tallying: exclusion set frozen (verified: then r freeze acks)
    Closing --> FT: tally_deadline
    Tallying --> FS: verified: no selection, or n_selected below min_selected
    Tallying --> Finished: θ sums (verified: 2θ − 1), all agree
    Tallying --> FI: sums disagree
    Tallying --> FT: tally_deadline
    Finished --> [*]
    FC --> [*]
    FT --> [*]
    FI --> [*]
    FS --> [*]
```

`Finished` and the `Failed` states are final. A failed election is never retried or
retallied; the organizer has to create a new one. Before `tally_deadline` passes, the organizer
can move it later with a signed `POST /extend` (`Organizer::extend_tally_deadline`): each new
deadline must be later than the current one and at most `max_tally_deadline` (24 h) after the
close. The timers are hub flags:

| Timer | Default | What it bounds |
|---|---|---|
| `ceremony_timeout` | 60 s | From creation until all ν keys are in |
| `ack_timeout` | 30 s | From offering a batch until q acks are in |
| `report_timeout` | 30 s | From the close until the hub stops waiting for all ν reports and settles for θ. Verified: after it the hub freezes with r Ready messages once every missing warden is disconnected, refused or silent for this long; it bounds silence, not proving time (a proving warden reports progress), so keep it above the wardens' `progress_interval` (10 s) and well above one proof (0.9 s at P16) |
| `ready_deadline` | 30 min | Verified: from the close, the latest freeze with r Ready messages while wardens still report progress. A warden clears about `complaint_threads` × this / 0.9 s complaints in it at P16 (4 threads: about 8,000), counting only packages that arrived too late to be proved during voting (see "Sizing" under [Limits](#limits)) |
| `quarantine_timeout` | 2 min | Verified: a package held after a custody NACK without a valid complaint for this long is offered again in the next epoch; one not logged backs off, doubling up to 16 times this. The close waits for held packages up to `tally_deadline` after the close request or the scheduled end |
| `nack_grace` | 10 s | Verified: after a custody quorum, the longest wait for connected wardens that have not answered, so a slow warden's NACK counts; a batch commits as soon as all have answered, and a warden silent for `silent_batches` (3) batches in a row is not waited for until it answers in time |
| `reconnect_grace` | 30 s | Verified close: a disconnected warden counts as down this long after its last message. Verified admission: a warden disconnected for less than this may still ack the offer in flight |
| `progress_stall` | 60 s | Verified close: progress keeps a warden waited for only if its count went down within this |
| `partial_grace` | 10 s | Extra wait for more partial sums after the θ-th arrives |
| `tally_deadline` | 1 h | From the close until a result exists; keep it above `ready_deadline` plus the acks and the tally proofs. The organizer can extend it, up to `max_tally_deadline` (24 h) |
| `selection_deadline` | 30 min | Verified: from the freeze of X, the latest the hub's selection proof may be ready; past it the election fails as `SelectionFailed` |

### What if wardens are down?

A warden can be down, slow or restarting at any time. The table shows what each stage needs.

| Stage | What the stage needs | Wardens that may be down | If more are down |
|---|---|---|---|
| Creating the election | Every committee warden connected to the hub | 0 | The hub refuses with `CommitteeNotConnected`. Nothing is created |
| Key ceremony | A signed key from all ν wardens within `ceremony_timeout`. A warden that reconnects in time gets the request again | 0 at the deadline | `Failed(CeremonyTimeout)`. Wardens destroy their seeds. Create a new election |
| Voting | q custody acks per batch within `ack_timeout` | ν − q | The batch is rejected with `InsufficientCustody` and the log is unchanged. The election stays `Ready`, and the SDK sequencer retries |
| Close | Exclusion reports (verified: Ready messages). The hub freezes the exclusion set when all ν are in. After `report_timeout` it freezes as soon as θ are in (verified: r, once every missing warden is down, refused or silent, at the latest at `ready_deadline`; then r freeze acks) | ν − θ (verified: ν − r) | The hub keeps waiting. With too few at `tally_deadline`: `Failed(TallyTimeout)`, no tally |
| Tally | θ partial sums | ν − θ, counting abstains | `Failed(TallyTimeout)` at `tally_deadline`, no tally. Fewer than θ published sums reveal nothing about the votes |
| After the tally | Nothing | Any | The result stands. A warden that was down destroys its seed when it comes back |

What a warden does when it comes back:

- It restarts from its sqlite database and its seed file, reconnects to the hub (retrying every
  100 ms to 5 s) and asks for the state of each open election. It repeats that poll every 30 s.
- During voting it catches up. It downloads the log and the batches it missed from the hub, and
  before storing anything it checks the key set, the chain of log heads, every certificate and the
  bytes of every batch against `D_b`. It sends no ack for batches that are already in the log, and
  it acks new ones as usual.
- At the close it catches up first, then reports. A report that arrives after the freeze is stored
  but never changes the exclusion set. If that warden cannot open a counted package, it abstains.
- It never signs a second partial sum. The signed message is written to the database before it is
  sent, and after a crash the warden sends the stored bytes again.
- If the hub stays unreachable, the warden destroys its seed 24 hours after the election's end
  time. An election that has not been tallied by then can no longer be tallied.

### What the hub can and cannot do

There is one hub and no replica. While it is down, nothing moves: no ballots are accepted and no
tally is computed.

A crash loses no committed data. The hub keeps everything in sqlite and resumes every open election
when it restarts. The final manifest and the exclusion set are written once and never recomputed,
so a restarted hub serves the same bytes as before. Wardens reconnect on their own. A batch that
was still collecting acks is dropped, and the sequencer submits it again. The timers run on the
wall clock from stored timestamps, so a hub that stays down past `ceremony_timeout` or
`tally_deadline` fails the election when it comes back.

The design assumes the hub is honest. A hub that misbehaves is still limited:

| A misbehaving hub cannot | Why |
|---|---|
| Open a package or learn a share | It holds no ML-KEM key, share or mask |
| Forge a warden key, custody ack, exclusion report, partial sum or abstain | Each one carries an SLH-DSA signature that is checked against the local trusted list |
| Swap in its own wardens or KEM keys | Voters and wardens verify the key set against their local list. A warden also checks that the set holds its own key |
| Change or reorder a batch after the wardens recorded it as committed | Each warden recomputes the log head from its own copy and refuses a manifest that does not match. A certificate binds a batch to its position, but before that position is committed an honest warden also acks a replacement batch offered for it. So the hub alone can collect valid certificates for two different batches at the same uncommitted position and show either one to outsiders |
| Get a second partial sum from a warden | A warden binds to the first manifest and exclusion set it sees. A different one gets `ConflictingTallyInput`, and the warden publishes nothing more for that election |
| Publish a tally that the partial sums do not give, or an exclusion set that the signed reports do not give, without `verify_election` failing | The verifier recomputes both from the signed messages |
| In a verified election, get an altered package, or one without a valid ballot proof, acked or stored by a warden | Every warden checks every package's proof with its own validator before it acks a batch, and before it stores a batch during catch-up. The proof binds `e` and the package digest |
| In a verified election, get a sum over a selection that no honest warden checked, or over two different freezes | Each warden checks the selection proof over its own log and X and acks one freeze, and publishes only under a certificate of r acks; two certificates would need an honest warden to ack twice |
| In a verified election, count a dummy, an excluded entry, two ballots of one voter, or a ballot nobody sent | The selection proof shows `b_k` from the openings, the rolls and X; wardens and verifiers check it |
| In a verified election, exclude an honest package | An exclusion needs a valid complaint proof, which an honest package does not have; hub, wardens and verifiers check every complaint |
| In a verified election, count a wrong sum | The hub and every verifier check each sum's tally proof against entries they rebuild from the log |
| Replay a voter's earlier package after a re-vote | Every warden refuses a batch with a package digest or `(handle, nonce)` already in its stored log |
| Impersonate a voter to the CSP, or ballot under their id, without their `sk_v` | The ballot proof shows the CSP credential over `voter_id` and knowledge of `sk_v` with `voter_id = SHAKE256(76 02 08 00 \|\| sk_v)`; the hub sees openings, never `sk_v` |

| A misbehaving hub can | Effect |
|---|---|
| Stop or stall the election | No result. The hub is trusted for liveness |
| Refuse or delay ballots | Censorship |
| Decide who is eligible and add packages under any voter id | Wardens and verifiers never see voter signatures. A forged later package replaces a voter's real one. In a verified election whose ballot proof covers the CSP credential (the ballot STARK verifies its ML-DSA-65 signature over `eid \|\| voter_id \|\| weight` in the proof, and every warden checks the proof), the hub can do this only with that voter's credential, from the voter or the CSP |
| Alter an honest package before it is committed, in an election without the verified flag | `h_i` binds only `K_i`, so a warden opens a changed `e_i` to its share shifted by the change and counts the ballot. The forgery can be a function of the honest ballot (its vote plus a delta, without knowing the vote). The warden open does not detect it; a change that is not on one polynomial across the wardens shows only as inconsistent partial sums when more than θ wardens answer. [Verified mode](#verified-mode) closes this |
| Choose which batches enter the log, and which reports make the freeze | It shapes the counted set |
| Shrink the counted set to one ballot | The tally then equals that ballot. Wardens accept the exclusion set the hub sends; `verify_election` catches a false one only afterwards. A verified election excludes only proven-bad packages, so the hub can shrink the counted set only by censoring batches before they are logged |
| In a verified election, keep a warden's Ready or complaints from reaching the freeze | Packages that only that warden proved bad stay counted (it abstains); only provably bad packages move (see "A late option on a bad ballot" above) |
| In a verified election, count a voter's earlier ballot instead of the last (R1) | The order of one voter's ballots is the hub's private intake sequence, so the selection proof cannot check it; the hub cannot add a ballot or count two, and each ballot it could pick was really sent by the voter |
| In a verified election, keep an honest package out with a lying NACK (a dishonest warden) | It is held at most `quarantine_timeout`, then offered again (alone if NACKed again) until logged, and the close waits for it. One warden holds at most `max_held_per_warden` packages at once, one NACK per batch acts, and with `max_unproven_nacks` packages logged without its complaint its NACKs are ignored until late proofs reverse those strikes; a "complaint" that fails refuses it from then on |

Three mechanisms carry the "cannot" table. Every warden message is signed. The keys those
signatures are checked against come from local config, never from the hub. And there is the
publish-once rule: each warden publishes one partial sum per election and the hub stores one
manifest and one exclusion set, because two sums over counted sets that differ by one ballot would
reveal that ballot's share.

## Quick start

You need Rust 1.99 (pinned in `rust-toolchain.toml`).

```sh
cargo build --release -p wardens-sim -p wardens-hub -p wardens-node
```

The fastest way to see a full election is the simulator. This run starts a hub and five wardens as
separate processes, casts 220 ballots, closes the election and verifies the result:

```sh
target/release/wardens-sim run --nu 5 --theta 3 --q 4 --nf 16 --max-value 10 \
  --voters 200 --revote 0.10 --batch 256 --mode processes \
  --work-dir ~/.cache/vocdoni-wardens/sim/smoke --out ~/.cache/vocdoni-wardens/sim/smoke.md
```

It prints `RESULT OK` and exits 0 only if two things hold: the hub's tally equals the expected tally
(each voter's last vote), and `verify_election` passes against the locally loaded trusted list. It
also writes a markdown report to `--out`.

## Benchmarks

Two runs of the simulator, each with 10,000 voters, 16 fields per ballot and 10% revotes, so
11,000 ballots in 43 batches of up to 256. The hub and all wardens ran inside one process on one
machine: an AMD Ryzen 9 9950X3D (16 cores, 32 threads). The machine was shared with other work,
with a 1-minute load average between 2.7 and 4.2.

| Metric | ν=5, θ=3, q=4 | ν=8, θ=5, q=6 | What it includes |
|---|---|---|---|
| Package size | 6,337 bytes | 10,081 bytes | One ballot as the wardens store it |
| Envelope size | 11,598 bytes | 15,342 bytes | Package plus the voter's ML-DSA key and signature, as sent to the hub |
| Ballot build time | p50 0.81 ms, p95 1.96 ms | p50 0.98 ms, p95 2.16 ms | Sharing, ν ML-KEM encapsulations, masking and the ML-DSA signature, in native code |
| Warden open time per package | 63.1 µs mean | 68.3 µs mean | One warden: ML-KEM decapsulation, unmasking and the share check. Measured in the running wardens during ingest |
| Custody ack latency per batch | p50 167 ms, p95 176 ms | p50 193 ms, p95 203 ms | From batch submission to a verified certificate: the hub checks every ballot signature, every warden stores the batch and signs with SLH-DSA, and the sequencer verifies the acks |
| Ingest throughput | 1,518 ballots/s | 1,326 ballots/s | 11,000 ballots over the submission phase (7.2 s and 8.3 s) |
| Close to result | 3.63 s | 3.24 s | From the close request to `Finished`, including the hub's 2 s partial grace |
| Hub database | 88.9 MiB | 134.6 MiB | sqlite `.db` after `Finished`; the WAL adds 7.3 and 7.8 MiB |
| Database per warden | 87.9 MiB | 109.3 MiB | sqlite `.db` after `Finished`; the WAL adds 4.8 and 5.8 MiB |

The partial grace is the time the hub waits for partial sums beyond the first θ. The simulator sets
it to 2 s; the hub's default is 10 s.

What the numbers say about feasibility:

- Package size grows linearly with the committee: `97 + ν·(1120 + 8·nf)` bytes. Almost all of it is
  the 1,088-byte ML-KEM ciphertext per warden. Each warden keeps about 8 KiB per ballot at ν=5 and
  10 KiB at ν=8.
- SLH-DSA signing is slow by design, and it is expected to be the largest part of the custody ack
  latency. The reports do not break the latency down, so this is not measured separately. A warden
  signs once per batch, whatever the batch size. The hub handles the batches of one election one
  at a time, which makes the throughput roughly the batch size divided by the ack latency.
- Voter and tally costs are small. A ballot takes about 1 ms to build, and a warden opens a package
  in under 70 µs, so re-opening 10,000 counted packages takes well under a second of CPU time.
  Most of the close-to-result time is the 2 s grace.

The simulator writes a full report for each run, with the machine details and the database sizes
before and after the close. To reproduce the first run:

```sh
target/release/wardens-sim run --nu 5 --theta 3 --q 4 --nf 16 --max-value 10 \
  --voters 10000 --revote 0.10 --batch 256 --mode in-process \
  --work-dir ~/.cache/vocdoni-wardens/sim/af1 --out ~/.cache/vocdoni-wardens/sim/af1.md
```

For the second, use `--nu 8 --theta 5 --q 6` and a different `--work-dir` and `--out`.

## Architecture

| Crate | Role |
|---|---|
| `wardens-crypto` | Goldilocks field, Shamir, ML-KEM-768, SHAKE256 per-warden stream (masks and commitment), Blake3 hashing, SLH-DSA (wardens) and ML-DSA (voters, organizer) wrappers. No IO. |
| `wardens-protocol` | Canonical encodings, params, key ceremony, ballot packages, batches and custody certificates, selection, tally, wire types. No IO. |
| `wardens-hub` | HTTP API, warden WebSocket sessions, sqlite batch log, election state machine, scheduler. Binary `wardens-hub`. |
| `wardens-node` | Warden daemon: session, sqlite store, seed files, ceremony, custody, catch-up, tally, secret destruction. Binary `warden`. |
| `wardens-sdk` | Organizer, voter, sequencer and verifier clients. |
| `csp` | Credential service provider: issues ML-DSA-65 voter credentials after an allowlist, email code or password check. No IO beyond your sender and store. |
| `wardens-sim` | Voting simulator and feasibility runner. |
| `wardens-e2e` | End-to-end tests over real sockets. |

## Running the simulator

`wardens-sim run` creates an election, builds and submits the ballots, closes the election, waits
for the result and writes the report. Voter keys and votes come from `--seed`. All ballot
randomness comes from the OS CSPRNG.

There are two modes:

- `--mode in-process` runs the hub and the wardens as tasks of the simulator process. The
  benchmarks above use it.
- `--mode processes` spawns `target/release/wardens-hub` and `target/release/warden`. The quick
  start uses it.

`--work-dir` must be empty or absent. The other flags are `--hub-bin`, `--warden-bin`, `--seed`
(default 1), `--ack-timeout-secs` (default 120) and `--partial-grace-secs` (default 2).

The report gives two warden open times. In in-process mode the first one comes from the running
wardens (`WardenHandle::metrics`). The second is always a local `open_share` micro-benchmark on
1,000 packages, and it is the only one available in processes mode.

### Load testing: `wardens-sim stress`

`wardens-sim stress` starts the hub and N wardens as separate processes and runs K elections in
parallel on them, each with its own committee (ν of the N wardens), voters, revotes and concurrent
submitters. Every election goes through the key ceremony, submission, close and tally, and the
result is checked with `verify_election`. The report gives throughput, per-batch latency
percentiles, close times, and CPU, memory and database size per process. `--sdk-retry` submits
through the stock SDK `Sequencer` and its default `RetryPolicy`.

```sh
target/release/wardens-sim stress --wardens 8 --elections 8 --nu 5 --theta 3 --q 4 --nf 16 \
  --voters 5000 --revote 0.2 --work-dir ~/.cache/stress/b8 --out b8.md
```

Measured on one 32-thread machine, every process on the same host, with ballots that carry no
validity proof, with the harness's hub flags `--ack-timeout-secs 120 --partial-grace-secs 2`
(not the hub defaults):

| Load | Throughput | Batch latency p50 / p99 |
|---|---|---|
| 1 election, 5 wardens, batches of 256 | 1,838 ballots/s | 136 ms / 157 ms |
| 8 elections in parallel, 8 wardens, 20 % revotes (the command above) | 8,575 ballots/s | 438 ms / 606 ms |
| 8 elections in parallel, 8 wardens, 10,000 voters each | 8,508 ballots/s | 446 ms / 551 ms |
| 16 elections in parallel (the host is saturated) | 8,887 ballots/s | 861 ms / 1,183 ms |
| 4 elections, batches of 16, 32 submitters each | 526 ballots/s | 3.9 s / 3.9 s first attempt to certificate |

Every tally matched. On the current code that includes a SIGTERM of the hub during submission
and a warden killed at close; earlier versions were also tested with a warden or the hub killed
(`kill -9` or SIGTERM) during the key ceremony, submission or close, and the end-to-end tests
cover restarts at small scale. A graceful hub restart costs a client using the stock SDK at most a
few retries (worst batch 4.3 s).

Sizing:

- A warden spends about 120 ms of one core signing each custody ack (SLH-DSA-SHA2-128s), whatever
  the batch size. One warden acks at most about `cores / 0.12` batches per second across all its
  elections, so use large batches (256 or more) and give each warden its own machine.
- Within one election the hub keeps one batch in custody at a time, so one election moves at most
  about one batch per ack round trip (about 2,000 ballots/s with batches of 256 on separate
  hosts).
- A full election queue makes a submission wait in FIFO order (hub flag `--batch-queue-wait-ms`,
  at most 16 waiters per election) before it gets 503 `Busy` with a randomized `Retry-After`. The SDK's default
  `RetryPolicy` backs off with jitter and honours it.
- Run the hub and the wardens with `MALLOC_ARENA_MAX=2`: under constant load glibc's per-thread
  arenas grow the hub to about 425 MiB over a 440,000-ballot run. An earlier version measured
  485 MiB without the cap and about 154 MiB with it, at the same throughput; the capped run was
  not repeated.
- One warden down at close adds up to `report_timeout` (30 s) before the hub freezes the
  exclusion set with θ reports.
- `report_timeout` must exceed the time the slowest healthy warden needs to report, or every
  close freezes with only the θ fastest reports and spends the ν − θ margin of the tally. A warden
  holding about 275,000 packages reported in about 8 s (NVMe, hot cache), roughly linear in its
  packages, so near 10^6 packages per warden raise `--report-timeout-secs` well above 30 s.

Known scaling limits, not addressed yet: the per-batch SLH-DSA ack (a faster ack key or hub-side
coalescing of small batches would raise it), one SQLite connection per process with fsync under its
lock (about 94 batches/s for the hub and 41 per warden), and no metrics endpoint.

## Running the hub and wardens by hand

The hub reads a registry file and each warden reads a trusted list. Both use the same format: one
warden per line, `<SLH-DSA public key hex> <display name>`. They are separate files on purpose.
The registry only tells the hub which wardens may connect. The trusted list is the trust anchor
for wardens and SDK clients.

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

Both binaries stop gracefully on SIGINT or SIGTERM. While the hub stops, requests get 503
`Unavailable` with `Retry-After: 1`, which the SDK retries. The hub's timeouts are flags:
`--ack-timeout-secs`, `--ceremony-timeout-secs`, `--report-timeout-secs`, `--tally-deadline-secs`
and `--partial-grace-secs`. The batch queue has `--max-batch`, `--max-queued-batches`,
`--batch-queue-wait-ms` and `--max-batch-waiters` (see "Limits"). Elections are created through
`wardens-sdk`; there is no CLI for that besides the simulator.

Upgrading a warden from a release without a schema version migrates `warden.db` once at startup,
in one transaction that logs its start and end. It needs free disk of about twice the database
(the file also ends about twice its size), so back up `warden.db` first. The migration cannot be
undone: an older warden binary starts on a migrated database but fails every offer and open.

This release adds the close side of hidden revotes. Wire changes: the `ZeroDeal` push and its
`ZeroPackage` answer, `GET /zero-packages/{dealer}` and `GET /selection`; `Freeze`,
`FreezeRequest` and `FreezeSummary` carry the selection digest, flag-data digest, zero-set
digest and `n_selected` (the counted-set digest is gone); proven partials sign the freeze digest
(tally v2); `FailReason::SelectionFailed` and `BelowMinSelected`; hold markers are gone.
Storage: `hub.db` version 9 (zero packages, selections, the full freeze, secrets sealed with
XChaCha20-Poly1305; a pre-release version 7 file with plaintext secrets, or version 8 with
secrets sealed in the earlier format, is refused, start it from a new file) and `warden.db`
version 7 (`zero_packages`), both migrated at start-up. Hubs need a `SelectionProver`, a
`SelectionVerifier` and a `ZeroVerifier`, wardens a `ZeroProver`, `ZeroVerifier` and
`SelectionVerifier`; verified params must meet the capacity rule and `dummies_max >
dummies_min`. A verified election of params version 1 is failed at load.

The previous release added the admission side of hidden revotes. Wire changes (session protocol version
3): package v4 (the handle in the identity field; v3 is refused), `BallotEnvelope.opening`,
`ElectionParams.revotes` (params version 2), `CreateElection.dummies`, `CensusResponse.dummies`,
`ElectionInfo.flag_keys`, the `FlagKey` push and its `FlagKeyAck`, and a submit response that
lists committed batches (`BatchCommittedResponse.batches`) instead of one certificate;
`AdmissionError::TooManyRejected` and `HubConfig::max_rejected_per_voter` are gone. Storage:
`hub.db` version 7 (dummies, openings, flag keys; the quarantine's per-voter index is dropped)
and `warden.db` version 6 (`flag_keys`), both migrated at start-up. Elections of an older
release (params version 1) are still read and served, but cannot take part any more: their
voters' v3 packages are refused.

The previous release added proven complaints, resolved at admission, and chunked transfer. Wire changes:
the session handshake carries a protocol version (`Challenge` and `SessionAuth`, now version 2),
and a mismatch is refused at connect with `ProtocolVersion`; in verified elections a warden
answers an offer it cannot fully open with `CustodyNack`, the submit response lists the packages
left out (`BatchCommittedResponse.quarantined` and `.refused`, `AdmissionError::Quarantined`,
`QuarantineFull` and `TooManyRejected`; `.already_logged` is filled by the SDK only), the hub
pushes `QuarantineResolved` when a held package is rejected or
superseded, and wardens send `Ready`,
`Complaint` and `Progress` instead of `ExclusionReport`; `FreezeRequest` carries Ready messages
instead of exclusion reports; a `FreezeCertificate` holds r acks instead of ν; both sides send
any message over 8 MiB as `Chunk`s, and the WebSocket message limit drops to 8 MiB plus framing.
`GET /freeze` now serves a summary, and these routes are new: `GET /readys/{index}`,
`GET /readys/{index}/status`, `GET /complaints/{index}/{digest}`, `GET /packages/{digest}` and
`POST /extend`. Upgrade the hub and every warden together, and only between elections: a verified
election closed under an older release cannot finish under this one. At startup the hub migrates
`hub.db` to schema version 6 (the `readys`, `complaints`, `quarantine` and `warden_flags` tables
with write-once triggers, and a stored tally deadline that only moves later; a released version 5
file is migrated, its complaint rows copied with their proof digests). A `hub.db` written by a
pre-release build of this release (version 5 with Ready completeness, or version 6 without
`elections.close_requested_at`) is refused at startup with a message saying so; start it from a new file.
Each warden migrates `warden.db` to schema version 5 (the `complaints` queue with proof digests
and upload flags, and the `quarantine` table). `verify_rejection` now takes only the verified key
set. The hub's default `transfer_budget` rises to 1,539 MiB. The previous release added the verified tally (`FreezeRequest`,
`FreezeCertificate`, `FreezeAck`, `ProvenPartial`, `GET /freeze`, `GET /tally-proofs/{index}`,
`GET /batches/{n}/packages`, hub schema 4, warden schema 3).

Never upgrade a warden while an election it serves is live. Packages are stored as received, and a
release with a new package version cannot open the old ones: after the upgrade the warden reports
every stored package of the old version as `bad_transport`, which excludes those ballots.

## Credentials (CSP)

`csp` is a credential service provider. It checks that a person may vote and hands out a
credential. It is a library, not a service: you wrap it in your own HTTP layer.

A credential is an ML-DSA-65 signature over `eid || voter_id || weight` (the weight as 8
little-endian bytes), with the `csp-credential` tag. It is 3,381 bytes. The weight is in `1..=2^32-1`. A verifier checks it with a
locally configured CSP public key and the `eid` and `voter_id` it expects. No blind signatures are
needed, because ballots are already hidden.

Each person gets one credential per election. If they retry with the same voter key, they get the
credential again with the stored weight. A different voter key is refused.

Three conditions ship with the crate:

- `Allowlist`: a CSV of identifiers with optional weights. It does not authenticate anyone: pass it
  only an identifier your own layer has already verified (for example an SSO subject), or use it as
  the eligibility list of `EmailOtp`.
- `EmailOtp`: a one-time code sent by email.
- `Passwords`: a per-voter password.

For SSO, certificates or anything else, implement `Condition` yourself.

The example trusts the identifier it is given. In a service that string must come from your own
authentication, never from the request body.

```rust
use csp::{Allowlist, Credential, CspSigningKey, Issuer, MemoryStore};

let eid = [1u8; 32];
let voter_id = [2u8; 32];
let list = Allowlist::from_csv(eid, "alice@example.org,7\n")?;
let issuer = Issuer::new(CspSigningKey::from_seed(&[9u8; 32]), MemoryStore::new());

let cred: Credential = issuer.issue(&list, &eid, &"alice@example.org".to_string(), &voter_id)?;
let weight = cred.verify(&issuer.public_key(), &eid, &voter_id)?;
assert_eq!(weight, 7);
```

Caveats:

- `MemoryStore` is not durable. After a restart, the same person could get a second credential.
  Implement `IssuanceStore` on your database with a unique key on `(eid, identity_key)`.
- Use one condition per election, or conditions that return the same identity for the same person.
- The built-in limits are per address or per user only (send cooldown and cap, tries per code,
  password lockout). Add per-IP limits and a captcha in front of `send_code` and `issue`.
- The `Passwords` lockout map holds 10,000 users; when it is full the oldest entry is dropped, even
  a locked one. Without a per-IP limit in front, an attacker can evict a lock with 10,000 requests.
- If you later run a weighted tally, keep `max_value × Σweights < p`.

A custom condition is one `check` method. This one accepts a shared token:

```rust
use csp::{Condition, Denied, ElectionId, Grant, Identity};

struct Token(ElectionId);

impl Condition for Token {
    type Proof = String;
    fn check(&self, eid: &ElectionId, proof: &String) -> Result<Grant, Denied> {
        if *eid != self.0 {
            return Err(Denied::NotEligible);
        }
        if proof != "open-sesame" {
            return Err(Denied::BadProof);
        }
        Ok(Grant { identity: Identity::new("member-1"), weight: 5 })
    }
}
```

Test vectors for other-language verifiers and the future STARK are in
`crates/csp/tests/vectors/credential_v2.json`.

## Trust model and limits

### Who is trusted for what

Wardens are assumed honest. They may be offline, slow or restart. There are no contribution
proofs; that is a non-goal of this milestone (verified elections have their zero-blinding: the
zero packages). A
[verified tally](#verified-tally) removes the trust in the wardens' arithmetic and in their
exclusions (an exclusion needs a complaint proof) and has every warden check the hub's counted
set, but a quorum of r wardens is still needed for liveness.

The hub is a single honest process. It is trusted for liveness, for the content and order of the
batch log, and for delivering one manifest and one exclusion set. Trusting the log includes
trusting eligibility, because wardens do not re-check voter signatures or the census.
[What the hub can and cannot do](#what-the-hub-can-and-cannot-do) spells this out.

Voters may misbehave in two ways only: by sending a bad KEM ciphertext, which gets the package
excluded (in a verified election once a warden proves it), or by copying other packages. Value range and polynomial degree are not enforced unless
the election is [verified](#verified-mode) and its validator proves them; the default
`NoProofValidator` checks nothing.

Without such a proof that gap has a price. One census member with a modified client can put its
shares on a polynomial of degree θ or more, or give unrelated shares to different wardens, and every
warden still opens the package as valid. With more than θ partial sums the consistency check then
fails and the election ends `Failed(Inconsistent)` with no tally. With exactly θ partial sums the
hub publishes a wrong tally marked `Unchecked`, and its value depends on which θ wardens answered.
The same client can also share a value above `max_value` on a correct polynomial: the partial sums
stay consistent and the tally moves by that amount. `verify_election` rejects a field tally above
`max_value` times a bound on the counted ballots (the smaller of `census_size` and the number of
logged packages), which catches a large out-of-range value but not a small one.

### Privacy

Fewer than θ wardens, together with the hub and all public data, learn only the per-field tally of
the counted set, assuming ML-KEM-768 is IND-CCA and SHAKE256 keyed with the 32-byte `K_i` behaves
as a PRF (the public `h_i` and the masks are disjoint parts of its output). For the counted
ballots this is the paper's Thm. 1 (machine-checked for uniform masks). Superseded and excluded
ballots are outside that theorem's statement: they enter no sum, so they are hidden by Lemma 2 and
the mask alone; this extension is argued, not machine-checked.

In a verified election the counted set is not public: what is public is every logged entry
outside X and its masked flags, and the sums weigh each entry by its flag, so fewer than θ
wardens and the public see neither which entries count nor, through the zero packages, more than
the tally. The selection proof replaces the public rule; a hub that knows the openings knows
which entries are a voter's (it is trusted not to tell), see [Hidden revotes](#hidden-revotes).

All of this holds only if the hub chooses the counted set honestly. Wardens check the manifest
against the certified log and check that `exclusion_digest` recomputes, but they acknowledge any
batch and accept any exclusion set the hub offers. In a verified election each warden also
checks every complaint behind the set and the selection proof before it acks the freeze, and
no sum is released without a quorum certificate, so no two sums cover different freezes. Only provably bad packages can be excluded, so with a colluding hub the privacy bound stays
at θ colluding wardens; the hub still chooses which batches enter the log.

The complaints themselves reveal only the bit "this warden's decapsulation does not reproduce
`h_i`", which the signed Ready list states anyway; the proofs must be zero-knowledge for the
warden's key (see "What a verified election still trusts").

Outside verified elections, who voted, when, how often and which packages were excluded are
public by design, and publishing raw partial sums is safe only because the counted set is
public. Verified elections hide who and how often (handles, epochs, dummies) and add the
zero-blinding a hidden counted set needs: the zero packages. With θ = 1 a single warden sees every vote, so that setting needs the
`allow_theta_one` flag, and the voter SDK refuses such an election unless the caller opts in with
`VoterPolicy { allow_theta_one: true }`.

### Secrets and backups

The only election secret a warden writes to disk is the per-election seed, in
`<data_dir>/secrets/<election_id>.seed` (mode 0600). Shares and KEM keys are never written. The
seed is overwritten, fsynced and unlinked when the election has finished or failed, or 24 hours
after its `end` if the hub is unreachable. The warden database holds only public data, so it
does not use `secure_delete`.

This is logical erasure on an ordinary filesystem. SSD remapping, filesystem snapshots and backups
are out of scope, so **exclude `secrets/` from backups**.

**Never restore a warden database from a backup during a live election.** The publish-once rule
relies on the database, and a restored one can sign a second partial sum over a different counted
set.

**Never restore or roll back the hub database for an election that has closed or has any partial
sum published.** Treat that election as failed and create a new one instead: a rolled-back hub can
close again over a different manifest, so different wardens would publish over different counted
sets, and sums over two such sets together reveal the sub-tally of the ballots where they differ.

### Limits

- ν ≤ 16 and `nf` ≤ 16.
- At most 512 packages per batch (`max_batch`; the simulator raises the hub's limit to its
  `--batch` if that is larger) and 16 batches per election queued or in admission
  (`--max-queued-batches`). On a full queue up to 16 submissions per election
  (`--max-batch-waiters`) wait for a slot in arrival order, for at most 5 s
  (`--batch-queue-wait-ms`); the others, and those that time out, get 503 `Busy` with a random
  1-3 s `Retry-After`, before any signature is checked. The SDK backs off exponentially with
  jitter. `RetryPolicy::default()` sleeps at most 60 s in total between its up to 16 attempts,
  but each attempt can itself wait `--batch-queue-wait-ms` and then for custody, so one call can
  last well over 60 s. `RetryPolicy::backoff` is the base of that exponential wait, no longer a
  fixed wait between attempts, so a policy of many short attempts now ends on the 60 s budget.
  The SDK also retries a 502, 503 or 504 whose body is not a hub error, as from a proxy. A
  waiting submission holds its body, so waiting bodies take at most 16 × 64 MiB per election;
  bodies still being uploaded are not bounded by this.
- A submission takes its queue slot or waiter seat before its signatures are checked, so
  unauthenticated requests with a plausible header can hold them and push honest submitters of
  one election to `Busy`. Put a per-client rate limit in front of the batch route.
- Census of at most 10^6 voters, request bodies of at most 64 MiB, and
  `max_value * census_size < p`.
- Catch-up fetches the whole batch log in one response: about 32 KB per batch at q = 4 and 128 KB
  at q = 16. A warden accepts at most 1 GiB, which is about 33,500 batches at q = 4 and 8,400 at
  q = 16. Raise the warden's `--http-timeout-secs` if you expect logs over a few hundred MiB.
  Paginated catch-up is future work.
- Verified elections: a ballot proof takes at most 8 MiB, and a batch's packages and proofs at
  most 48 MiB with framing (`MAX_VERIFIED_BATCH_BYTES`); the hub refuses a larger batch with
  `BatchTooLarge` before admission. So each catch-up batch response, certificate included, stays
  under the warden's 64 MiB response limit; a custody offer over 8 MiB travels in chunks (below).
  Catch-up fetches one batch per request; only the log itself is fetched whole (above).
- A tally proof can take minutes. The warden runs the prover on a blocking thread, so its
  session and its other elections keep going; the hub drops no warden for being slow, and the
  only bound on a sum is `tally_deadline`.
- Large messages travel in chunks of 8 MiB (`CHUNK_BYTES`) under one frame id, one open transfer
  per session, and the receiver checks a digest of the whole message on reassembly. One chunked
  message is at most 768 MiB (`MAX_TRANSFER_BYTES`), and a warden's at most 513 MiB (a proven
  partial). All warden sessions together hold at most `transfer_budget` (1,539 MiB, three such
  messages) in open transfers, counted on bytes received, and one session at most a third of
  it, so two sessions never leave a third without room. A chunk that finds no room within
  `transfer_idle` (60 s, served in arrival order) drops its transfer with `Busy` and the session
  stays; the warden sends it again at its next reconciliation. A transfer whose next chunk does
  not arrive within `transfer_idle`, or that is not complete within `transfer_deadline` (15 min),
  is dropped with its session. A tally proof takes at most 512 MiB (`MAX_TALLY_PROOF_BYTES`) and a complaint proof
  at most 8 MiB (`MAX_COMPLAINT_PROOF_BYTES`). The counted set is bounded by the injected tally
  prover's proof size under 512 MiB (the end-to-end tests' prover needs 32 bytes per counted
  ballot), not by a message cap. No message holds more than one complaint proof, so the number of
  complaints is bounded by the census, not by a message size: a Ready takes 64 bytes per listed
  package, and wardens and verifiers fetch, check and drop proofs one at a time.
- A session handles at most 32 warden-initiated frames at once (more get `Busy`), and each
  election worker queues at most 1024 commands; a full queue answers `Busy`, drops a tick, or
  makes a close wait. The hub checks complaint proofs on a hub-wide pool of up to 8 threads.
- The re-admission backoff of each held package, the epoch in progress (its submissions and
  dummy ballots) and the carried-over submissions live in the hub's memory. After a hub restart
  every package held for `quarantine_timeout` is due again at the next epoch and its backoff
  starts over; the submissions of the interrupted epoch get no answer and are sent again by
  the SDK. Rows, openings, strikes and the close request are persisted.
- Verified elections hold at most `max_quarantine` (10,000) packages in quarantine through NACKs
  at once per election and at most `max_held_per_warden` (1,000) on one warden's NACKs; parked
  packages are outside both caps, about 1.5 MB each. A re-admitted package keeps only its digest.
  An epoch takes at most `max_epoch_intake` submitted packages (the hub queues at most twice
  that, then answers `Busy`) and as many held packages due again.
- Sizing. The complaint prover of the ballot STARK (stark repository, `crates/complaint`) takes
  0.90 s per proof on one thread at P16 (0.20 s with 32 threads on one proof), with a 1.25 MB
  proof and 0.57 GB of memory per proof in flight; at P8, 0.57 s and 1.82 MB. Checking one takes
  about 25 ms with the STARK verifier, on a hub pool of up to 8 threads. The hub's own path
  (load, parse, store on the election worker) took 44 ms per 1 MiB complaint sent one at a time
  in a release build with an instant verifier
  (`the_hub_checks_an_uploaded_complaint_in_bounded_time`), so size about 70 ms per complaint end
  to end; its throughput with uploads in parallel is not measured. With
  `complaint_threads` = k a warden proves k / 0.9 complaints a second (4 threads: 4.4; 32 cores
  with about 19 GiB free: 35), complaints of logged packages first. A bad package sent during
  voting is NACKed, proved, uploaded and rejected at that rate while voting goes on; it costs the
  close nothing. The close carries only the residual: every bad final package logged without its
  targeted warden's proof. That is a package logged while the warden was offline at its admission;
  one it NACKed when its NACKs no longer held (beyond `max_held_per_warden`, after
  `max_unproven_nacks` strikes, or later than `nack_grace` because it was busy); and one
  re-admitted after `quarantine_timeout` because the warden's proving was behind, which needs more
  than k × 120 / 0.9 bad packages aimed at it within one `quarantine_timeout` (about 530 with 4
  threads). All but the first need only voters, sent in the last minutes or under sustained load.
  A package NACKed while the quarantine is full is refused, not logged. The election fails only
  if, for each of ν − r + 1 targeted wardens, that residual exceeds what it proves in time: about
  k × (time left after it caught up) / 0.9 s. Without r complete Readys there is no freeze before
  `tally_deadline` (1 h, which the organizer can extend to 24 h with `POST /extend`), less the
  time the tally proofs need, so a warden back at the close proves at most about 4 × 3600 / 0.9 ≈
  16,000 packages with 4 threads and 128,000 with 32 cores, up to 24 times that with the
  extension, and only while q of the other wardens can still ack them at admission. Each needs its own
  census credential and a valid ballot proof, and names its `voter_id` publicly. At the freeze each
  warden and each verifier checks one complaint per excluded package, skipping the packages it
  listed itself: (ν − 1) × residual × 1.25 MB of hub egress to the wardens (ν = 5 and 8,000
  packages: 40 GB) plus residual × 1.25 MB per verifier, and residual × 25 ms of checking each.
  Raise `complaint_threads` or `ready_deadline` (and `tally_deadline` with it) for a larger margin.
- Bandwidth. Every warden downloads every ballot proof, so hub egress is about ν × the ballot
  proof size per ballot (ν = 5 with 1.5 MB proofs: 7.5 MB per ballot, about 750 GB for 100,000
  ballots), and every auditor also downloads one complaint proof per excluded package. Smaller
  profiles, a larger FRI blowup or proof aggregation reduce it.
- Wardens verify the ballot proofs of a batch on up to 8 threads (`MAX_PROOF_THREADS`); the
  reported failure is the lowest failing position.
- The hub rebuilds the counted entries from its log for every partial of a verified election
  (it reads every counted package), and `verify_verified_election` downloads every logged
  package (without ballot proofs) and every tally proof.
- A warden session queues at most 64 pushes. A warden that falls further behind is disconnected,
  then reconnects and catches up.
- The hub checks the 16 KiB size limit of the `SessionAuth` frame only after it has received it,
  and the socket accepts messages of up to 8 MiB plus framing (the limit is set per socket at the
  upgrade). So an unauthenticated WebSocket can make the hub buffer that much for
  `auth_timeout` before it is dropped; a per-address connection limit in front of the hub closes
  this. Authenticating in the upgrade
  request, or a handshake under a small message limit, is future work.

Not in scope: TLS, rate limiting, hub replication, committee selection, on-chain anchoring, and the
backup policy of warden machines.

One follow-up is required before any deployment where a warden shares a host with untrusted code:
`Fp` add, sub and mul are variable-time. Replace them with a branch-free Goldilocks reduction
(2^64 ≡ 2^32 − 1).

## Building a voting protocol on it

The crates give you threshold tallying and ballot custody. A production voting protocol built on
top of them has to add what this proof of concept leaves out:

| This repository | What a production protocol adds |
|---|---|
| `BallotValidator` trait, verified mode with no proof system in this repository | A ballot validity proof (each value in range, sharing degree < θ, masks and commitments consistent), for example a STARK |
| `TallyProver` and `TallyVerifier` traits, no tally proof system in this repository | A zero-knowledge tally proof of each partial sum over the counted set |
| `ComplaintProver` and `ComplaintVerifier` traits, no complaint proof system in this repository | A zero-knowledge proof of ML-KEM-768 decapsulation and the `h_i` mismatch (relation C1), statistically zero-knowledge per proof |
| Raw partial sums, public `voter_id` | Zero-blinding of partial sums, required once voter identity is hidden |
| Hub batch log and `log_head` | Anchoring the log head somewhere the voters trust, such as a blockchain |
| Catch-up from the hub | Catch-up from other wardens or archives, checked against the batch digest `D_b` |
| Per-election KEM keys, deleted after the tally | A key-rotation policy that fits the protocol's election schedule |

## Development

The workspace needs Rust 1.99 or newer (`rust-version` in `Cargo.toml`).

```sh
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo fmt --check
```

The end-to-end tests in `wardens-e2e` start real hubs and wardens, so the full test run takes
several minutes. `cargo test -p wardens-sim` runs only the simulator's three unit tests. CI runs
the same checks, plus a release build and a simulator smoke run.

## Relation to DAVINCI

The crates are independent of any voting protocol, but they were built with one use in mind:
[DAVINCI v3-PQ](https://spec.davinci.vote/v3-pq/), Vocdoni's post-quantum voting protocol, where
masked Shamir shares replace threshold ElGamal for ballot secrecy and warden custody replaces
Ethereum blobs for data availability.

The table maps each piece of this repository to its counterpart in DAVINCI v3-PQ. It comes from
the design notes. "Proposal" is Vocdoni's warden-custody data-availability proposal for
DAVINCI, and "the paper" is the masked Shamir shares paper this design follows; neither is
published in this repository.

| PoC | DAVINCI v3-PQ |
|---|---|
| CanonicalPackage v1 (with `voter_id`, 32-byte nonce) | v3 §5.1 CanonicalPackage (voteID, pkgCommit); the port maps `voter_id` to the slot / PQ key binding |
| `pkgDigest = H("pkg-digest", ...)` (derive_key context) | v3 §5.1 unkeyed `Blake3(CanonicalPackage)`; the port switches to v3's |
| No ciphertext digest `d`; `pkgDigest` (signed by the voter) covers the ciphertexts | paper §4 `d = H(c_1..c_ν)` in the `R_cast` statement; a port with a ballot proof must bind the ciphertexts (`d` or `pkgDigest`) into the proof statement |
| `D_b`, `CustodyAck` (binds `batch_no`, `prev_head`), `CustodyCertificate` | proposal §4.3 (digest, ack) and §4.4 (acks verified in the ZisK batch guest; `D_b` in public outputs) |
| Hub batch log + `log_head` | L1 `ProcessRegistry` state roots + `archiveAcc` |
| Hub catch-up | warden peers / archives authenticated against `D_b` |
| Revotes, last package wins, public `voter_id` | not in the paper (its board takes one ballot per voter); v3 §5.3 / §9.2 with hidden writes and θ-gated write logs |
| `select_counted` + exclusion set from honest reports | v3 §9.2 / §10.1 with complaint proofs |
| Raw partial sums, no zero-blinding | v3 §10.3 zero-blinding, mandatory once `voter_id` is hidden |
| Sit-out rule | v3 §9.2 "complains in time or sits out" |
| `BallotValidator` (no proof) | v3 §6 ballot STARK, or the light-validity / VOLE alternatives |
| Per-election KEM keys, crypto-shredded seed | v3 §4 per-epoch registered keys (to be reconciled in v3) |
