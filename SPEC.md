# vocdoni-wardens specification

This is the specification of vocdoni-wardens: the protocol, its formats and encodings, the ballot
and complaint proofs, eligibility, the limits, the measured costs and the trust model, as
implemented in this repository. [README.md](README.md) explains how to build and run it, and
[AGENTS.md](AGENTS.md) holds the rules for changing it.

## Contents

- [1. Introduction](#1-introduction)
  - [1.1 Conventions](#11-conventions)
  - [1.2 Components](#12-components)
  - [1.3 Related documents](#13-related-documents)
- [2. Overview](#2-overview)
  - [2.1 The idea in one example](#21-the-idea-in-one-example)
  - [2.2 The parties](#22-the-parties)
  - [2.3 One election, step by step](#23-one-election-step-by-step)
  - [2.4 Election states](#24-election-states)
  - [2.5 Custody](#25-custody)
- [3. Lattice commitments](#3-lattice-commitments)
  - [3.1 Seed derivation](#31-seed-derivation)
  - [3.2 Randomness sampler](#32-randomness-sampler)
  - [3.3 Public matrix and commitment](#33-public-matrix-and-commitment)
- [4. Formats and encodings](#4-formats-and-encodings)
  - [4.1 Version constants](#41-version-constants)
  - [4.2 Hashing and domain separation](#42-hashing-and-domain-separation)
  - [4.3 Ballot package](#43-ballot-package)
  - [4.4 Election params and organizer requests](#44-election-params-and-organizer-requests)
  - [4.5 Election metadata](#45-election-metadata)
  - [4.6 Verification code](#46-verification-code)
- [5. Eligibility](#5-eligibility)
  - [5.1 Census and CSP modes](#51-census-and-csp-modes)
  - [5.2 Eligibility check](#52-eligibility-check)
  - [5.3 Voter cap](#53-voter-cap)
  - [5.4 Election groups](#54-election-groups)
- [6. Tally](#6-tally)
  - [6.1 Aggregate check](#61-aggregate-check)
  - [6.2 What if wardens are down?](#62-what-if-wardens-are-down)
  - [6.3 What the hub can and cannot do](#63-what-the-hub-can-and-cannot-do)
  - [6.4 Ballot order](#64-ballot-order)
  - [6.5 Ingest queue](#65-ingest-queue)
- [7. Verified mode](#7-verified-mode)
  - [7.1 Admission rules](#71-admission-rules)
  - [7.2 Verified tally](#72-verified-tally)
  - [7.3 What an election still trusts](#73-what-an-election-still-trusts)
  - [7.4 Ballot policy](#74-ballot-policy)
- [8. Ballot STARK](#8-ballot-stark)
  - [8.1 What the proof shows](#81-what-the-proof-shows)
  - [8.2 Why ML-KEM and the seed are not in the circuit](#82-why-ml-kem-and-the-seed-are-not-in-the-circuit)
  - [8.3 Tables](#83-tables)
  - [8.4 Parameters and limits](#84-parameters-and-limits)
  - [8.5 Packing](#85-packing)
  - [8.6 Ballot rules](#86-ballot-rules)
  - [8.7 Eligibility and election setup order](#87-eligibility-and-election-setup-order)
  - [8.8 Who verifies ballot proofs](#88-who-verifies-ballot-proofs)
- [9. Aggregate openings](#9-aggregate-openings)
  - [9.1 What Counted establishes](#91-what-counted-establishes)
  - [9.2 What stays trusted](#92-what-stays-trusted)
  - [9.3 Constant time](#93-constant-time)
  - [9.4 Test coverage of verified elections](#94-test-coverage-of-verified-elections)
  - [9.5 Capacity](#95-capacity)
- [10. Proven complaints](#10-proven-complaints)
  - [10.1 Seed and malformed claims](#101-seed-and-malformed-claims)
  - [10.2 Zero knowledge of complaints](#102-zero-knowledge-of-complaints)
  - [10.3 Complaint proof cost](#103-complaint-proof-cost)
  - [10.4 Resolution at admission](#104-resolution-at-admission)
  - [10.5 The residual](#105-the-residual)
  - [10.6 Test coverage of complaints](#106-test-coverage-of-complaints)
- [11. STARK security](#11-stark-security)
- [12. Credentials (CSP)](#12-credentials-csp)
  - [12.1 Credential format](#121-credential-format)
  - [12.2 CSP ballots](#122-csp-ballots)
  - [12.3 Issuance](#123-issuance)
  - [12.4 Conditions](#124-conditions)
  - [12.5 CSP caveats](#125-csp-caveats)
  - [12.6 Test vectors](#126-test-vectors)
  - [12.7 Gate](#127-gate)
- [13. Operation](#13-operation)
  - [13.1 Registry and trusted list](#131-registry-and-trusted-list)
  - [13.2 Signals, timeouts and versions](#132-signals-timeouts-and-versions)
  - [13.3 Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)
  - [13.4 Sizing under load](#134-sizing-under-load)
  - [13.5 Explorer API](#135-explorer-api)
  - [13.6 Command-line verifier and Docker test network](#136-command-line-verifier-and-docker-test-network)
- [14. Costs and benchmarks](#14-costs-and-benchmarks)
  - [14.1 Sizes](#141-sizes)
  - [14.2 Lattice code](#142-lattice-code)
  - [14.3 Measured numbers](#143-measured-numbers)
  - [14.4 History](#144-history)
- [15. Trust model and limits](#15-trust-model-and-limits)
  - [15.1 Security contract](#151-security-contract)
  - [15.2 Who is trusted for what](#152-who-is-trusted-for-what)
  - [15.3 Privacy](#153-privacy)
  - [15.4 Secrets and backups](#154-secrets-and-backups)
  - [15.5 Limits](#155-limits)
  - [15.6 Limits of the proofs and the binaries](#156-limits-of-the-proofs-and-the-binaries)
    - [TypeScript SDK](#typescript-sdk)
- [16. Building a voting protocol on it](#16-building-a-voting-protocol-on-it)
- [17. Relation to DAVINCI](#17-relation-to-davinci)

## 1. Introduction

A Rust proof of concept of **lattice-committed Shamir wardens**: a way to count encrypted votes with
a committee, built only on cryptography that is expected to resist quantum computers. Each voter
splits every ballot field into shares, one per committee member (a *warden*), and commits to each
share with a short lattice commitment whose randomness only its warden can recompute. After the vote
closes, each warden adds up its shares and that randomness and publishes one signed aggregate. A
threshold of those aggregates gives the tally, every aggregate is checked against the public
commitments, and no individual ballot is ever decrypted.

The wardens also store the ballots and sign for them, so the same committee works as the
data-availability layer for the election. This repository measures what all of that costs when it
runs end to end. It is a standalone building block: any voting protocol can use it as its
threshold tallying and data-availability layer.

Every election is [verified](#7-verified-mode): a zero-knowledge STARK shows that each ballot
package is well formed for its voter's weight ([Ballot STARK](#8-ballot-stark)), and a
zero-knowledge proof backs a warden's complaint about a package it cannot open ([Proven
complaints](#10-proven-complaints)). The one hub binary and the one warden binary have both
injected ([Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)). The proofs are Plonky3 0.8.0
batch STARKs over Goldilocks with hiding FRI and BLAKE3 Merkle trees, with a vendored
`p3-batch-stark` that caches each instance's quotient degree at setup; there is no Poseidon anywhere
in the build.

It is a proof of concept, not hardened. It runs on localhost without TLS, and it assumes honest
wardens (an election still trusts a quorum of them for liveness; ballot validity rests on the
proofs, which any verifier can re-check). Do not use it for a real election. [Security
contract](#151-security-contract) states what is and is not claimed.

### 1.1 Conventions

- The key words MUST, MUST NOT, SHOULD and MAY, in capitals, are used as in RFC 2119.
- Rules are also stated in the present tense ("a warden refuses a batch over the voter cap"). Each
  such sentence states what this implementation enforces and is a requirement on any compatible
  implementation. Measured figures (costs, timings, sizes of runs) are informative.
- `p = 2^64 − 2^32 + 1` (Goldilocks). ν (nu) is the committee size, θ (theta) the threshold, q the
  custody quorum, r the freeze quorum, `nf` the number of ballot fields and `N` the voter cap.
- `H(tag, m)` is Blake3 in derive-key mode with the context `"vocdoni-wardens v1 " || tag` and a
  32-byte output ([Hashing and domain separation](#42-hashing-and-domain-separation)).
- This document describes the current state of the code. It changes in the same commit as any
  change to the protocol, a format, a limit, a security assumption, the trust model or a measured
  cost.

### 1.2 Components

| Crate | Role |
|---|---|
| `wardens-crypto` | Constant-time Goldilocks field, Shamir, the lattice commitment (sampler, NTT, matrix, share commitments, aggregate check), ML-KEM-768, SHAKE256 seeds, Blake3 hashing, SLH-DSA (wardens) and ML-DSA (voters, organizer) wrappers. No IO. |
| `wardens-protocol` | Canonical encodings, params and eligibility, CSP credentials, key ceremony, ballot packages (v8, full and public form), batches and custody certificates, selection, tally and aggregate check, complaints, wire types. No IO. |
| `wardens-hub` | HTTP API, warden WebSocket sessions, sqlite batch log, election state machine, scheduler. A library: the binary is in `wardens-daemons`. |
| `wardens-node` | Warden daemon library: session, sqlite store, seed files, ceremony, custody, catch-up, tally, secret destruction. The binary is in `wardens-daemons`. |
| `wardens-sdk` | Organizer, voter, sequencer and verifier clients. |
| `csp` | Credential service provider: issues ML-DSA-65 voter credentials (the protocol's `wardens_protocol::credential`) after an allowlist, email code or password check, for a census or for a CSP-mode election. No IO beyond your sender and store. |
| `wardens-sim` | Voting simulator and feasibility runner. |
| `wardens-e2e` | End-to-end tests over real sockets. |
| `wardens-ballot` | No Plonky3. Ballot modes and their native check, policy, its digest and its census check, packing and the tally decoder, public-value layout, witness encoding (the Shamir coefficients and one opening seed per warden), and the native `keccak_ref` and `rq_ref` references (the latter evaluates at the roots of `X^256 + 1`, for the complaint's ring identities). |
| `wardens-circuit` | The ballot STARK: its tables, the statement, the prover and verifier (`ElectionCircuit`), the proof wire format, the hub's and wardens' `StarkValidator` and the voter's `build_ballot`. `STATEMENT.md` documents the AIR. |
| `wardens-complaint` | Proven complaints: a zero-knowledge proof of a seed claim or a malformed claim about warden `i`'s ML-KEM-768 decapsulation of a package's ciphertext, revealing nothing else, with the native ML-KEM reference and its ml-kem 0.3.7 differentials and the Keccak table. `wardens_complaint::wardens` implements the `ComplaintProver` and `ComplaintVerifier` traits with it. `README.md` has the relation, the constraints and the numbers. Binary `complaint-bench`. |
| `wardens-wasm` | The wasm-bindgen entry `prove(policy, package, witness, weight)`, its timed variant, `lattice_kat()` and the harnesses (`run.mjs`, `kat.mjs`, examples `fixture`, `native`, `verify`). The wasm library is `ballot_stark_wasm`. |
| `ballot-sumcheck-proof` | Standalone sumcheck-based proof of the same ballot STATEMENT as `wardens-circuit`, its polynomial commitment behind a trait with four hash-based backends (p3's FRI, Basefold, Ligero, WHIR; eight profiles). `STATEMENT.md` is the exact relation, the backends and the profiles; a native bench harness compares every backend against the STARK. Not in `default-members`, not wired into the hub, wardens or `PROOF_SUITE`. |
| `wardens-daemons` | The production binaries `wardens-hub` and `warden`, with the `StarkValidator`, the complaint verifier and (warden) the complaint prover always injected; ballot policies come with `CreateElection` ([Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)). |
| `wardens-sdk-wasm` | The SDK's verifier and client exports for WebAssembly and native use: keys, decoders, organizer and voter operations, the whole-election verifier and the light receipt check. The TypeScript SDK loads it. |
| `wardens-cli` | `wardens-cli verify election` and `verify receipt`, the native verifier ([Command-line verifier](#136-command-line-verifier-and-docker-test-network)). |
| `packages/wardens-sdk-js` | `@vocdoni/wardens-sdk`, the TypeScript SDK ([TypeScript SDK](#typescript-sdk)). |
| `packages/wardens-ui` | `@vocdoni/wardens-ui`, what both web apps share: the theme, the layout and common components, the hub selection and the trusted-list handling. |
| `apps/explorer` | The web explorer: a static single-page app over the explorer API that re-checks elections and receipts, by verification code or receipt file, in the browser. |
| `apps/votingapp` | A demo voting app for a test network: a described vote (title, description, questions of type single, multiple or ranked) with three access modes (personal links, e-mail invitations through the gate, an open link with a robot check and a CSP credential). It creates verified elections with throwaway organizer and voter keys kept in the browser, lets voters cast and change ballots, shows each a verification code and checks the finished result by itself. |
| `wardens-e2e-verified` | End-to-end tests with real proofs (`verified.rs`): a weighted census, a real hub and five warden nodes in one process, forged envelopes, aggregate openings, proven complaints and voter receipts. |
| `vendor/p3-goldilocks` | `p3-goldilocks` 0.8.0 with only the Poseidon files removed (`UPSTREAM.md`, checked by `scripts/check-vendor.sh`). |
| `vendor/p3-batch-stark` | `p3-batch-stark` 0.8.0 plus the quotient-degree cache of `crates/wardens-circuit/UPSTREAM-p3-batch-stark.md` (`UPSTREAM.md`, checked by `scripts/check-vendor.sh`). Proofs are byte-identical with and without it. |

### 1.3 Related documents

- [`crates/wardens-circuit/STATEMENT.md`](crates/wardens-circuit/STATEMENT.md): the exact ballot
  STARK statement, every table, column and constraint group with its ID and soundness argument.
- [`crates/wardens-complaint/README.md`](crates/wardens-complaint/README.md): the complaint proof's
  relation, design, constraints, soundness, zero knowledge, wire format and measurements.
- [`crates/wardens-crypto/params/README.md`](crates/wardens-crypto/params/README.md): the lattice
  parameter scripts and their outputs.
- [`crates/wardens-circuit/UPSTREAM-p3-batch-stark.md`](crates/wardens-circuit/UPSTREAM-p3-batch-stark.md):
  the upstream Plonky3 change that caches the quotient degree, applied through the vendored
  `p3-batch-stark`.
- [`vendor/p3-goldilocks/UPSTREAM.md`](vendor/p3-goldilocks/UPSTREAM.md) and
  [`vendor/p3-batch-stark/UPSTREAM.md`](vendor/p3-batch-stark/UPSTREAM.md): the vendored crates and
  their exact differences from upstream.

## 2. Overview

### 2.1 The idea in one example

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

The wardens never combine shares of a single ballot. Each warden adds up the shares it got from all
voters and publishes only that sum: 16, 30 and 44. Adding lines gives another line, `2 + 14x`, and
its value at zero is the sum of the votes. Any two of the published sums are enough to find it: the
line through (1, 16) and (2, 30) crosses zero at 2. The third sum, 44, lies on the same line, which
is how the tally cross-checks the sums. In the real system every sum also has to open
the public commitments to the shares ([Aggregate check](#61-aggregate-check)).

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
- The arithmetic is modulo a 64-bit prime (Goldilocks, `p = 2^64 − 2^32 + 1`), so a single share is
  a uniformly random number.
- A ballot has up to 64 fields, and each field is shared separately.
- Each share is committed to under short randomness. The voter derives one short secret randomness
  vector `r_i` per warden from an ML-KEM-768 encapsulation. The commitment `(t0_i, t1_i)` fixes
  `r_i` (through `t0_i`) and hides the share in `t1_i`, so the warden that can recompute `r_i`
  recovers its share and nobody else can. The ν commitments, with their ν ML-KEM ciphertexts, form
  one *package*.

### 2.2 The parties

- The organizer creates the election, signs who may vote (a census, or a CSP key and a voter cap)
  and may close it early. Its signature over the params anchors them: the committee, θ, q, the
  census root or the CSP key, the window and the ballot rules. The election id is
  `H("election-id", var(organizer_pk) || nonce)` ([Election params and organizer
  requests](#44-election-params-and-organizer-requests)), so it names the organizer key, and every warden, voter
  and verifier checks the id and the signature before it uses the params. A hub creates elections
  only for organizer keys on its allowlist ([Limits](#155-limits)).
- Voters build packages. A *sequencer* collects them and submits them in batches.
- The *hub* is a relay with a database. It passes messages between everyone else and the wardens,
  and it keeps the ordered log of batches. It holds no decryption key, no seed, no share and no opening.
- The wardens store every batch, sign for it, and later publish their sums. Each warden's identity
  is an SLH-DSA signing key.
- A verifier is anyone who re-checks the election afterwards.

Voters, sequencers, verifiers and wardens all load the list of trusted warden keys from a local
file. They MUST NOT take it from the hub.

### 2.3 One election, step by step

```mermaid
sequenceDiagram
    participant O as Organizer
    participant S as Voters + sequencer
    participant H as Hub
    participant W as Wardens
    participant V as Verifier
    Note over O,W: 1. Key ceremony
    O->>H: signed election params + ballot policy
    H->>W: key request
    W->>H: fetch policy and census
    W-->>H: signed ML-KEM key
    Note over S,W: 2. Voting, once per batch
    S->>H: batch of packages
    H->>W: custody offer
    W-->>H: custody ack
    H-->>S: certificate
    Note over O,W: 3. Close
    O->>H: close, or end time
    H->>W: final manifest
    W-->>H: Ready + complaint proofs
    H->>W: freeze request
    W-->>H: freeze ack
    Note over H,W: 4. Tally
    W-->>H: partial sum or abstain
    H->>W: Finished
    Note over W: destroy seed
    Note over H,V: 5. Verification
    V->>H: fetch log and result
    Note over V: verify_verified_election
```

1. **Key ceremony.** The organizer signs the election parameters: the committee, θ, the quorum q,
   the number of ballot fields `nf`, the eligibility rule (census root, or CSP key and voter cap),
   the ballot rules and the start and end times, and sends them with the ballot policy that
   `ballot_rules` binds. The hub accepts them only from an allowlisted organizer key and
   only if every committee warden is connected (`CommitteeNotConnected` otherwise). Each warden fetches the policy from the hub and checks it against the signed params
   ([Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)); in census mode it also fetches the census,
   checks it against the signed census root and stores it; then it draws a random seed, stores it in `secrets/`, derives a fresh ML-KEM-768 key for
   this election from it, and signs the public half. When all ν signed keys are in, the election is
   `Ready`. Voters check every key signature against their local trusted list before they build a
   ballot.

2. **Voting.** The voter builds a package and signs it with ML-DSA, and the voter or a sequencer
   submits it. The hub checks each envelope (voter in the census or holding a credential,
   signature valid, no duplicate, voter cap), stores the valid ones in its *ingest queue* and
   answers at once with one outcome per envelope ([Ingest queue](#65-ingest-queue)). It forms
   batches from the queue in arrival order and offers each to all wardens, each package with its
   voter's key, signature and credential. Every warden runs the same checks, then writes the batch to disk and returns a
   *custody ack*:
   an SLH-DSA signature that says "I hold this batch". The ack covers the election, the batch
   number, the previous log head and the batch digest `D_b`. The *quorum* q is the number of acks
   the hub needs before it appends the batch to the log. Every ack the hub holds when it appends
   (at least q, usually all ν, since it waits for the connected members after the quorum) forms the
   batch's *certificate*: with the batch's package digests anyone can check that a ballot is stored.
   A certificate of more than ν acks is refused before any signature is checked, and only the first
   ack of each committee position is checked and counted; at least q positions must verify. After
   acking, each warden tries to open its share of every package and notes which ones fail. A voter
   may vote again; its package with the highest signed `cast_at` wins ([Ballot order](#64-ballot-order)).

3. **Close.** The election closes when the organizer asks or when the end time passes. If a batch
   is still collecting acks, the close waits for it to finish. The hub answers a close request only
   once it is stored, and tries an accepted close again until it succeeds. It stores the *final manifest*
   (the number of batches and the log head) and sends it to the wardens, with the organizer's
   signed close request if there is one. The organizer signs `election_id || issued_at` under the
   tag `organizer-request/close-at`; a close issued before `start` is never valid, and the hub and
   the wardens refuse one issued more than `CLOCK_SKEW` (300 s) ahead of their clock. A warden MUST
   accept the close only with that signature or once its own clock reaches `end` (it allows 60 s
   of skew, `CLOSE_SKEW`), and only for a manifest its own log reaches, so a refused manifest binds
   nothing. Each warden makes sure it holds the
   whole log, then sends a signed Ready with a complaint proof for each package it cannot open
   ([Verified tally](#72-verified-tally)). The hub joins the proven complaints into the *exclusion
   set* and freezes it with a quorum certificate. The *counted set* is each voter's
   final package ([Ballot order](#64-ballot-order)), minus the exclusion set. A voter whose final
   package is excluded counts nothing; no earlier package is restored.

4. **Tally.** Each warden publishes exactly one signed message, and the hub keeps one per warden
index: a partial after an abstain, an abstain after a partial or a rejected partial, and a second
different partial all get `Conflict`. If a warden can open every package in the
counted set, it decapsulates each one again, adds up the shares per field and the randomness
vectors, and publishes the aggregate `(S_i, R_i)`: its *partial*. If even one counted package is
missing or does not open, it MUST publish an *abstain* instead. A sum over fewer packages would be
wrong, so the warden sits out. The hub computes the commitment sums of the counted set itself and
MUST refuse any partial that does not open them (see [the aggregate check](#61-aggregate-check)). After the
θ-th valid partial the hub waits, up to `partial_grace` ([Election states](#24-election-states)), for the other
connected wardens' partials, so the cross-check below runs; then it interpolates the tally from
the θ sums with the lowest warden indices. With more than θ sums stored by then it checks that the extra ones lie
on the same polynomial and marks the result `Consistent`. With exactly θ there is no other point to
compare against, and the result is marked `NoCrossCheck`. If the sums disagree, no tally is
published.

5. **Cleanup and verification.** When a warden learns that the election has finished or failed after
   an authorized close (one it accepted, the organizer's close signature, or `end` reached), it
   destroys its seed, so the shares can never be opened again; the hub alone can never erase it. At
   `end + MAX_TALLY_DEADLINE` (24 h) it destroys it anyway. Anyone can then re-check the key set,
   the log chain, the certificates, the freeze (exclusion set and its complaint proofs) and the tally with
   `wardens_sdk::verify_verified_election` and a local trusted warden list. That check first verifies
   everything that needs no batch (the key set and the organizer's signature, the log chain, the
   certificates and every partial and abstain signature), then downloads every batch without
   proofs (`GET /batches/{n}/packages`) and checks each package's census entry or credential, and
   its voter signature. It also checks every published aggregate against the commitments of the
   counted set.
   `verify_certificate_offline` checks the bytes of one batch against its certificate. The ballot
   proofs and the freeze are described under [Verified tally](#72-verified-tally).

### 2.4 Election states

```mermaid
stateDiagram-v2
    state "Failed(CeremonyTimeout)" as FC
    state "Failed(TallyTimeout)" as FT
    state "Failed(Inconsistent)" as FI
    [*] --> KeyCeremony: election created
    KeyCeremony --> Ready: all ν keys in
    KeyCeremony --> FC: ceremony_timeout or end
    Ready --> Closing: close or end time
    Closing --> Tallying: r freeze acks over the frozen exclusion set
    Closing --> FT: tally_deadline
    Tallying --> Finished: θ sums, all agree
    Tallying --> FI: sums disagree
    Tallying --> FT: tally_deadline
    Finished --> [*]
    FC --> [*]
    FT --> [*]
    FI --> [*]
```

`Finished` and the three `Failed` states are final. A failed election is never retried or
retallied; the organizer has to create a new one. Before `tally_deadline` passes, the organizer
can move it later with a signed `POST /extend` (`Organizer::extend_tally_deadline`): each new
deadline MUST be later than the current one and at most `MAX_TALLY_DEADLINE` (24 h) after the
close or the end, whichever is first. `MAX_TALLY_DEADLINE` (`wardens_protocol::params`) is one
protocol constant: wardens keep their seeds that long after the end, and no tally deadline,
configured or extended, runs past it. The timers are hub flags:

| Timer | Default | What it bounds |
|---|---|---|
| `ceremony_timeout` | 60 s | From creation until all ν keys are in. The ceremony also fails at `end` |
| `ack_timeout` | 30 s | From offering a batch until q acks are in |
| `report_timeout` | 30 s | From the close: after it the hub freezes with r Ready messages once every missing warden is disconnected, refused or silent for this long; it bounds silence, not proving time (a proving warden reports progress), so it SHOULD stay above the wardens' `progress_interval` (10 s) and well above one complaint proof (`t_p`, see "Sizing" under [Limits](#155-limits)) |
| `ready_deadline` | 30 min | From entering `Closing`, the latest freeze with r Ready messages while wardens still report progress. A warden clears about `proving_slots` × this / `t_p` complaints in it, counting only packages that arrived too late to be proved during voting (see "Sizing" under [Limits](#155-limits)) |
| `quarantine_timeout` | 2 min | a package held after a custody NACK without a valid complaint for this long is offered again; one not logged backs off, doubling up to 16 times this. The close waits for held packages up to `tally_deadline` after the close request or the scheduled end |
| `nack_grace` | 10 s | After a custody quorum, the longest wait for connected wardens that have not answered, so a slow warden's NACK counts; a batch commits as soon as all have answered, a warden silent for `silent_batches` (3) batches in a row is not waited for until it answers in time, and one marked late is waited for only `late_after` |
| `reconnect_grace` | 30 s | Close: a disconnected warden counts as down this long after its last message. Admission: a warden disconnected for less than this may still ack the offer in flight |
| `progress_stall` | 60 s | Close: progress keeps a warden waited for only if its count went down within this |
| `partial_grace` | 60 s | After the θ-th valid partial the hub finishes as soon as every committee member has a stored partial, abstain or refused partial, or has been disconnected for longer than `reconnect_grace` (after a hub restart every member counts as connected for that long); otherwise at the θ-th's time plus the larger of `partial_grace` and twice the time from the close (`TallyStart`) to the θ-th partial, never past the tally deadline. The later partials run the cross-check behind `Inconsistent` (`Consistent` instead of `NoCrossCheck`). The θ-th's time is stored, so a restarted hub resumes the wait. The hub logs the grace used, the members waited for and the partial count |
| `tally_deadline` | 1 h | From entering `Closing` until a result exists, never past `MAX_TALLY_DEADLINE` after the close or `end`, whichever is first. A close request that waits for held packages enters `Closing` later, so the result can come up to twice this after the request. It bounds the wardens' re-opening of the counted set ([Lattice code](#142-lattice-code)), the acks and the aggregate checks; it SHOULD stay above `ready_deadline` plus that time. The organizer can extend it, up to `MAX_TALLY_DEADLINE` (24 h) |

The hub does not check the SHOULDs above; the operator sets the timers consistently.

### 2.5 Custody

Each warden receives and stores only its own ciphertext `ct_i` of each package.

- **The offer.** A `CustodyOffer` names each package by its digest and body address
  (`digests`, `body_hashes`) and carries, as its last field `cts`, the recipient's own `ct_i` of
  each, in position order; it holds no envelope. The hub encodes the fields before `cts` once per
  offer and shares them across the committee; for each member it builds and keeps only that
  member's encoded `cts` suffix (at most `MAX_BATCH_PACKAGES` × 1,088 bytes, sent with the shared
  part as one message, chunked like any other). The re-offer of the rest after a NACK, a
  re-admission offer and the re-push to a member that reconnects are each built for that member's
  own index.
- **Superseded offers.** A warden handles one election's pushes in order. A custody offer for
  which a newer offer of the same batch (`batch_no`) is already queued is dropped unanswered,
  nothing stored or signed for it: the hub counts acks of the current `D_b` and silence on the
  current offer only, and every package of the older offer that is still in the batch, and that a
  NACK would name, is in the newer one.
- **The verified set.** A warden acks only bodies it fetched and checked itself: eligibility,
  voter signature and proof against the election's signed params and registered policy, and
  `cast_at` not over `CLOCK_SKEW` ahead of its clock. A body that passes is recorded with the
  rest of its fetch flush in one `synchronous=FULL` transaction: whole flushes of at most
  `RECORD_MAX_BODIES` (256) bodies and `RECORD_MAX_BYTES` (16 MiB) of packages each, a larger
  flush split, and a queue still filling waits at most `RECORD_GROUP_WAIT` (25 ms) for
  `RECORD_GROUP_BODIES` (16) bodies. It writes the package's public form in `package_bodies` and a
  `validated` row keyed by `(election_id, pkg_digest)` with its `body_hash`, `verified_at` (the
  warden's clock at the end of the check) and, for an announced body, the row's announced `seq`.
  Only after that commit does `EnvelopesChecked` name it, and a flush's bodies are named together
  once its last part committed, so the hub sees a request's rows ready at once. A body that hashes right and fails a check
  fails from every source, since its address fixes the bytes: it is kept in memory by address with
  its code (at most `ANNOUNCE_WINDOW` per election) and never fetched again for an offer. The set
  survives a restart; fetches in flight do not. A voter keeps at most `VALIDATED_PER_VOTER` (4)
  rows, the least recently verified (or acked) evicted, and an election at most
  `2 × ANNOUNCE_WINDOW` rows outside a pending batch: over it the warden first drops the rows
  whose announced `seq` is below the latest announcement's `first_seq` (rows that left the hub's
  queue), then records no pre-verification and reports it `Unavailable`. Bodies fetched for an
  offer or a catch-up are always recorded.
- **The check, in order.** (1) `digests`, `body_hashes` and `cts` of equal length, at most
  `MAX_BATCH_PACKAGES`, else `BadRequest`; an offer of the stored pending or committed batch (its
  `D_b` and digests) whose `body_hashes` differ from the stored ones is refused `Conflict`, and no
  stored ack goes back. (2) Each package needs a `validated` row (or a package of the pending
  batch) with the offered `body_hash`; the others are fetched before any pre-fetch and awaited at
  most `OFFER_FETCH_WAIT` (20 s); a body rejected here answers `BatchRejected` naming its
  position. (3) The own ciphertexts of every package held: one per package, 1,088 bytes, and
  `H("kem-ct", ct_i) = cd_i` of its own slot. A failure is a hub fault: the warden refuses the
  whole offer (`BadRequest`, which wins over what is missing), with no ack, no NACK, no complaint
  and no `bad_transport` status, and never blames the voter, who signed `cd_i`; the stored-ack
  shortcuts check the offered ciphertexts against the stored packages the same way. (4) Bodies
  still missing answer `BodiesMissing`; the fetches go on, so the next offer needs only the rest.
  (5) On the stored bytes: the batch's public bytes against `MAX_BATCH_BYTES`, a digest or
  `(voter_id, nonce)` repeated in the batch or the stored log, `cast_at` against the clock, every
  `pkgDigest` and `D_b` recomputed, then the open, the voter cap and the head chain in the store
  transaction, and the ack. With no ack stored for `(n, D_b)` the ack is signed alongside the
  open and stored in that same transaction; it is sent only after the commit, and a NACK or a
  refusal drops it unsent.
- **The late rule.** A package is acked only if its body was verified by `end + CLOSE_SKEW`
  (`verified_at`), whenever the offer was read: an offer read before that instant whose fetch
  ends after it is refused `InvalidState`, as its re-offer is, and after it the warden fetches
  nothing for an offer. A body verified later stays in the set for catch-up.
- **Storage.** The warden stores the public form of each package and its own `ct_i` in a private
  table, in the same transaction as the package row (pending, committed by catch-up,
  quarantined), before any ack. Pending to committed and quarantined to re-admitted keep the row.
  The public form is written once per election and digest (`package_bodies`, the digest
  recomputed from the bytes), after the transaction's checks passed, and the package rows
  reference it: an offer that replaces a pending batch, or a caught-up batch that differs from the
  pending one, writes only the bodies the election lacks, and in the same transaction deletes the
  replaced batch's bodies that no package references any more; a caught-up batch equal to the
  pending one writes none. Packages stored before schema 16 keep their bytes in
  `package_blobs`. With less than 2 GiB free on its data directory's filesystem the warden stores
  no batch: it answers the offer `Busy`, which the hub handles as a missing ack, and a catch-up
  stops with the same error until the next reconcile.
- **Catch-up and repair.** A warden fetches the public envelopes of missed batches from the
  public HTTP route, with their `body_hashes`, takes each body from the verified set or fetches and
  checks it as for an offer, checks the packages against `D_b`, and stores each `body_hash`; the
  batch's `validated` rows leave the set with the commit, as after `BatchCommitted`. It fetches its own ciphertexts
  with `FetchCiphertexts { election_id, batch_no, d_b }` over its authenticated session, never over
  HTTP, one batch per request. The hub derives the requester's index from the session identity and
  the election's committee, never from the request: a registered identity outside the committee
  gets `Unauthorized`, an unknown election or batch `NotFound`, another `D_b` `Conflict`, a
  terminal election `InvalidState`, and a second fetch in flight on that session and election
  `Busy`; there is no partial answer. The answer, `Ciphertexts { election_id, batch_no, d_b,
  index, cts }`, pairs each `pkgDigest` with the requester's `ct_i`, in position order. The node
  hands an awaited answer to its waiter straight from the session reader, before the push-id rule
  or any election queue, so a job awaiting it cannot deadlock; a lost session or a timeout cancels
  it, and the fetch is tried at most three times (`FETCH_TRIES`). An answer for another session or
  request is dropped. The warden checks the identifiers and its index, one entry per package, each
  package's digest, and every `H(ct_i) = cd_i` against its independently verified public batch,
  then stores the batch together with its own ciphertexts in one transaction. A failed fetch, a
  wrong count or a mismatch is a hub fault: nothing of that batch is stored, the local log does not
  advance, and catch-up retries on the next poll. Public-log sync and the completeness of the own
  ciphertexts are checked apart: each catch-up, and each poll in `Closing` or `Tallying`, also
  fetches the ciphertexts that committed packages lack here, even when the public head matches,
  and a failed repair does not hold up the log. A warden that learns from the election info that
  the election is terminal fetches nothing, nor does one whose seed is destroyed or past its hard
  expiry (`end + MAX_TALLY_DEADLINE`), even before the destruction is recorded.
- **Deletion and the lifecycle gate.** The hub stores an election's private ciphertexts (logged,
  held, quarantined) under a random key of its own, and deletes that key in the transaction that
  records `Finished` or any `Failed` state; once its WAL is truncated its files no longer hold that
  key ([Secrets and backups](#154-secrets-and-backups)). The unreadable rows go in the purge
  ([Retention](#137-retention)). A live election without its key row stores and serves nothing; a damaged key row counts as none, and
stops no other election. An
  election live at the upgrade to hub schema 24 has no key: its ciphertexts are stored as they are
  and deleted in that same transaction. There is no separate timer, since the hub reaches a terminal
  state by `tally_deadline`, at most `MAX_TALLY_DEADLINE` after the close or `end`, also after a
  restart. At start-up, before it serves anything, the hub deletes any key of an election already
  terminal. A held
  package's are deleted in the transaction that marks it `dropped` or `rejected`, and kept when it
  is re-admitted. Every private insert and fetch checks, in its own transaction, that the election
  is not terminal, so a delayed write never recreates rows after the deletion. A re-push to a
  reconnecting member comes from the election's serialized worker, only while its in-memory state
  is `Ready`; a terminal election's worker is gone with its cached per-member suffixes. A warden
  deletes its own ciphertexts in the transaction that records its seed destruction
  (`mark_destroyed`), under the existing authorized-close guard and hard expiry
  (`end + MAX_TALLY_DEADLINE`): an unauthenticated terminal notice does not bypass them. Its inserts
  (custody, catch-up, quarantine, repair) check in the same transaction that the election is not
  destroyed (`StoreError::Destroyed`). After the deletion no new opening or complaint proof starts
  (a proof already running may finish under the seed rule), and public verification and complaint
  verification need no private row. See [Secrets and backups](#154-secrets-and-backups) for the
  erasure itself.
- **Invariant.** A warden never opens, reports, NACKs or complains about a package without a
  hash-matching own `ct_i`. A missing or mismatched own ciphertext is a delivery or storage
  error, never `bad_transport`: the package stays unopened, and a stored ciphertext that no longer
  matches is dropped so it is fetched again. Only a correctly bound ciphertext whose seed fails the
  opening check enters the complaint path. Before a Ready, a freeze ack or an
  aggregate the warden checks that it holds every own ciphertext of the counted set (for the
  Ready, which is signed once, of every package it has not opened), since a past `ok` status is
  no evidence that the row is still there; without them it refuses, and retries later, rather than
  sign a Ready, ack, abstain or publish an aggregate over a subset. Before signing a new freeze ack it also checks each one's
  length and `cd_i`, and drops one that no longer matches for a repair; a freeze ack already
  stored is sent again as stored. It acks a freeze only if its `proofs_root` recomputes from the
  `body_hash` stored with each counted package (`BadRequest` otherwise), and signs that root
  under `freeze-ack-proofs`. Unavailability never changes the counted set.

## 3. Lattice commitments

### 3.1 Seed derivation

Concretely, a voter and a warden share a 32-byte key `K_i` (from the ML-KEM-768 encapsulation) and
a ballot context `ctx = H("ballot-ctx", eid || voter_id || nonce)`, a 32-byte Blake3 hash. The
warden's seed is `seed_i = SHAKE256(0x76 0x02 0x06 i || K_i || ctx)[0..32]` (`i` is the warden
index, the input is 68 bytes, and kind `0x06` is used for nothing else). Known answer
(`KAT_SEED`): `K = [0x33; 32]`, `ctx = [0x44; 32]` and `i = 3` give
`5a2b0d5b1c581d54b031c7dcf4765285d19ab69b714594c3a65800e3c8ad9e08`.

The lattice streams below are SHAKE256 over `u8(len(DST)) || DST || parts`, with the full domain
string as `DST` (shorter than 256 bytes) and every index a fixed-width byte, so the length byte
separates the domains.

### 3.2 Randomness sampler

The randomness is `r_i = ExpandR(seed_i)`: 18 polynomials of 256 coefficients each, so 4,608 integer
coefficients in `[−127, 127]` (`|r| ≤ 127`). The stream is
`SHAKE256(u8(28) || "vocdoni-wardens v1 lattice-r" || PROFILE_ID || seed_i)`; coefficient `t`
(degree `t mod 256` of polynomial `t / 256`) reads the next 24 bytes as a 192-bit little-endian
word `u`. The sample is `−127` plus the number of thresholds `T_j ≤ u` of a committed integer table
of 254 thresholds, the cumulative distribution of a discrete Gaussian with σ = 8 truncated to
`[−127, 127]`. The table is generated offline with exact arithmetic
(`crates/wardens-crypto/scripts/gen_cdt.py`), so the sampler uses no floating point.

The table is symmetric, `T_j + T_{253−j} = 2^192 − 1`, and only its upper half has the top bit
set; a compile-time check enforces both. The sampler therefore scans only the lower 127
thresholds, with no early exit: a word with the top bit clear is compared as it is, and one with
the top bit set is mapped to `2^192 − 2 − u` and the count mirrored, with `u = 2^192 − 1` giving
127. The output distribution equals the full 254-threshold scan's.

### 3.3 Public matrix and commitment

The public matrix `A` (5 × 18 polynomials) and the row `b` (1 × 18) over `Z_p[X]/(X^256 + 1)` come
from the election id alone:

- `matrix_seed = SHAKE256(u8(38) || "vocdoni-wardens v1 lattice-matrix-seed" || PROFILE_ID || eid ||
  u8(counter))[0..32]`. Known answer (`KAT_MATRIX_SEED`): `eid = [0x11; 32]` and counter 0 give
  `a12b5453254453498162d24582cde8e4b370ab15782b26059c1b4c407168b849`.
- Element `(kind, row, col)` is the stream `SHAKE256(u8(33) || "vocdoni-wardens v1 lattice-matrix"
  || PROFILE_ID || matrix_seed || u8(kind) || u8(row) || u8(col))`, kind 0 for `A` and 1 for `b`
  (row 0). Its 256 NTT slots take, in order, the stream's 8-byte little-endian words below `p`;
  other words are skipped.

The first 6 × 6 block of `[A; b]` MUST be invertible in every NTT slot; if it is not, the counter goes
up by one (0 to 255) and the matrix is expanded again, deterministically. For a share vector `s` (one
entry per field):

- `t0_i = A · r_i`: 1,280 field elements (5 rows × 256 NTT slots), 10,240 bytes;
- `t1_i = s + π(b · r_i)`: one field element per ballot field, where `π` takes the first `nf`
  coefficients of the product.

A warden decapsulates `ct_i`, derives `seed_i` and `r_i`, recomputes `t0_i` and accepts only if it
equals the package's, in constant time. Then `s = t1_i − π(b · r_i)` is its share. `t0_i` binds `r_i`
under the hardness of the short integer solution problem for the 5 × 18 matrix, and `t1_i` then
fixes `s`.

## 4. Formats and encodings

### 4.1 Version constants

Each versioned encoding below carries its version, and a decoder MUST refuse any version but the
current one (`ElectionParams::decode_canonical` refuses another params version, as `validate`
does). A change to one of these encodings MUST take a fresh version. Wire values (postcard) have
exactly one encoding: `wardens_protocol::wire::decode` refuses trailing bytes and any input that
does not re-encode to the same bytes, such as a padded varint.

| Constant | Value | Where | What it versions |
|---|---|---|---|
| `PROTOCOL_VERSION` | 14 | `wardens_protocol::wire` | Hub and warden sessions and wire types, and the `wardens-protocol` header of every election creation and ballot submission; 12 removed the report-based tally's messages and carries the ballot policy in `CreateElection`; 13 carries ballot proofs of profile P64x4 (`PROOF_VERSION` `0xB6`); 14 makes the custody offer digest-only (package digests, body hashes and the member's own ciphertexts), adds body announcements (`EnvelopesAvailable`, `EnvelopesChecked`, `BodiesMissing`), the fetch token of `SessionAccepted`, body hashes in batch responses and `proofs_root` in the freeze |
| `PARAMS_VERSION` | 5 | `wardens_protocol::params` | Organizer-signed election params; version 5 implies lattice profile `0x01` |
| `PACKAGE_VERSION` | 8 | `wardens_protocol::package` | The ballot package, with the voter-signed `cast_at`, in its full and its public form |
| `ENVELOPE_VERSION` | 2 | `wardens_protocol::package` | The ballot envelope (package, voter key, voter signature, optional validity proof, optional `csp_sig`); `package` is the full form when submitted |
| `PROFILE_ID` | `0x01` | `wardens_crypto::lattice` | The lattice profile (`profile_bytes`, 40 bytes) |
| `PROOF_VERSION` | `0xB7` | `wardens_circuit::wire` | The ballot STARK proof (layout of `wardens_ballot::layout`, FRI profile P64x4q29, compact openings). `0x12` to `0x16`, `0xA5` and `0xB4` are reserved and refused |
| `LEGACY_PROOF_VERSIONS` | `[0xB5, 0xB6]` | `wardens_circuit::wire` | The ballot STARK proofs of earlier elections (FRI profiles P16x4 and P64x4, chunks of 16, packing 4, upstream openings): verified for an election of a legacy suite only, never proved, refused at submission |
| `COMPLAINT_PROOF_VERSION` | `0xC6` | `wardens_complaint::proof` | The complaint proof (P32x4, 36 queries, PoW 20 / 8 / 20), of suites `0xB7 0xC6` and `0xB6 0xC6`. `0x63`, `0x64` and `0xC4` are reserved, never reused |
| `LEGACY_COMPLAINT_PROOF_VERSIONS` | `[0xC5, 0xC7]` | `wardens_complaint::proof` | Complaints of earlier elections (P16 with 45 queries and a 14-bit batch PoW; P64x4 with 30 queries and PoW 20 / 9 / 21): verified only for an election whose suite names them (`verify_complaint_of_suite`), never made |
| `ballot-sumcheck-proof` profile bytes | `0x49`, `0x4A`, `0x59`, `0x5A`, `0x69`, `0x6A`, `0x7B`, `0x7C`, `0x7D`, `0x7E` | `ballot_sumcheck_proof::config` | First byte of the benchmark sumcheck proof: high nibble the PCS backend (`0x4` FRI, `0x5` Basefold, `0x6` Ligero, `0x7` WHIR), low nibble the profile (`9`/`A` B16/B4 for FRI/Basefold/Ligero; WHIR uses `B`/`C`/`D`/`E` for WHIR_B16, WHIR_B4, WHIR_W6, WHIR_W5). Outside `PROOF_SUITE`; never a ballot-proof version |
| `AGGREGATE_VERSION` | `0x81` | `ballot_proof_aggr::config` | First byte of `AggregateProof`. `0x8x` is the free space; any other first byte is refused. Stage 1 `BatchProof` wraps one chunk of `ballot-sumcheck-proof` proofs whose algebraic checks the STARK aggregates |
| `PROOF_SUITE` | `[0xB7, 0xC6]` | `wardens_ballot::params` | Both proof versions, inside `ballot_rules` |
| `LEGACY_PROOF_SUITES` | `[[0xB5, 0xC5], [0xB6, 0xC5], [0xB6, 0xC6], [0xB7, 0xC7]]` | `wardens_ballot::params` | Suites of earlier elections: their `ballot_rules` still validate, and only an auditing validator (`StarkValidator::auditing`) registers them |
| `RULES_ENCODING_VERSION` | `0x02` | `wardens_ballot::params` | The `ballot_rules` input |
| `PARAMS_ENCODING_VERSION` | `0x04` | `wardens_ballot::params` | The STARK `params_digest` input |
| `POLICY_VERSION` | `0x03` | `wardens_ballot::params` | The policy bytes (at most 8,192, `MAX_POLICY_LEN`) |
| `WITNESS_VERSION` | `0x03` | `wardens_ballot::witness` | The ballot witness given to the prover |
| `GROUP_VERSION` | 1 | `wardens_protocol::group` | The group manifest and the rerun amendment ([Election groups](#54-election-groups)) |
| `HUB_SCHEMA_VERSION` | 24 | `wardens_hub::store` | The hub database (`PRAGMA user_version`); 16 logs the public form of each package and keeps its ciphertexts in a private table (`cts`); 17 adds election descriptions, state-change times, committees by warden and warden session times; 18 adds the ingest queue (`ingest_queue`, `ingest_refused`); 19 adds the purge time (`elections.purged_at`) and lets the purge delete what it takes, of terminal elections only; 20 writes each admitted envelope once, into `ballot_bodies`, which the queue, log and quarantine rows reference; 21 adds the group claims of shard descriptions (`v: 4`) and the group objects (`group_claims`, `group_objects`, [Election groups](#54-election-groups)); 22 stores each election's ballot policy (`election_policies`), drops the report-based tally's table (`exclusion_reports`) and refuses a file holding an unfinished election or one without `FLAG_VERIFIED`; 23 moves envelope and proof bytes to write-once body files (`ballot_bodies` keeps `body_hash` and lengths, `ballot_body_parts` is dropped), adds `body_unlinks`, the queue's `env_bytes`, `proofs_tree` and `freezes.proofs_root`; 24 adds each election's ciphertext key (`cts_keys`), under which the `cts` rows of elections created from then on are stored |
| `NODE_SCHEMA_VERSION` | 18 | `wardens_node::store` | The warden database (`PRAGMA user_version`); 14 stores the public form of each package and the warden's own ciphertexts apart (`own_cts`, `quarantine_cts`); 15 adds the purge flag of each election (`elections.purged`); 16 stores each package's public form once per election (`package_bodies`); 17 stores each election's ballot policy (`election_policies`), drops the cached outgoing messages (`exclusion_report`, `freeze_ack`, `tally_output`, in protocol 11 encodings; every election of a migrated file is terminal) and refuses a file holding an unfinished election or one without `FLAG_VERIFIED`; 18 adds `body_hash`, `body_id`, `verified_at` and `ann_seq` to `validated` (the verified set) and `body_hash` to `packages` |

A binary refuses a database of any other schema version and leaves it untouched. The hub migrates
a version 16 to 23 file to 24 and the warden a version 14 to 17 file to 18, each in the transaction
that reads the version, the hub then moving its queued and held envelopes into bodies ([Signals,
timeouts and versions](#132-signals-timeouts-and-versions)). A
warden's database MUST NOT be replaced while it holds a live election: at start-up a seed without
an election row is destroyed.

### 4.2 Hashing and domain separation

- `H(tag, m)` (`wardens_crypto::hash::h`) is Blake3 in derive-key mode with the context
  `"vocdoni-wardens v1 " || tag` (`DOMAIN_PREFIX`), absorbing the concatenated parts, with a 32-byte
  output; `h_secret` gives the same output and zeroizes the hasher. A signed message is
  `"vocdoni-wardens v1 " || tag || 0x00 || body`. `wardens_protocol::tags` lists every hash tag
  and every signing tag, and `tags::ALL` holds them all; hash and signing tags share one namespace,
  and no tag is ever reused or edited (table below).
- The ballot context is `ctx = H("ballot-ctx", eid || voter_id || nonce)`.
- The opening seed of warden `i` is `SHAKE256(0x76 0x02 0x06 i || K_i || ctx)[0..32]`; the header
  kind `0x06` (`SHAKE_KIND_SEED`) is used by no other SHAKE input
  ([Seed derivation](#31-seed-derivation)).
- The hub stores warden `i`'s ciphertext of a package XORed with
  `SHAKE256(0x76 0x02 0x10 i || key || pkgDigest)`, `key` the election's 32 random bytes; the header
  kind `0x10` (`SHAKE_KIND_CT_MASK`) is used by no other SHAKE input. It is a local storage format:
  no other party sees or checks it ([Secrets and backups](#154-secrets-and-backups)).
- The lattice streams use the domains `"vocdoni-wardens v1 lattice-matrix-seed"`,
  `"vocdoni-wardens v1 lattice-matrix"` and `"vocdoni-wardens v1 lattice-r"`
  (`wardens_crypto::lattice`), each followed by `PROFILE_ID`; `"vocdoni-wardens v1 lattice-kat"` is
  for known-answer vectors only.
- The STARK side uses `"vocdoni-wardens-stark v1 params"` (the `params_digest` context),
  `"vocdoni-wardens-stark v1 ballot rules"` ([Ballot rules](#86-ballot-rules)) and the public setup seed
  `"vocdoni-wardens-stark v1 setup"`.

These strings and headers are part of every digest, signature and proof. Changing one breaks every
stored election, signature and proof.

| Kind | Tags (`wardens_protocol::tags`) |
|---|---|
| Hash | `election-id`, `params`, `warden-id`, `voter-id`, `census`, `seed-commit`, `ballot-ctx`, `pkg-digest`, `kem-ct`, `batch-digest`, `key-set-digest`, `manifest`, `exclusion`, `counted-root`, `counted-node`, `commitment-sums`, `complaint-proof`, `aggregate-randomness`, `transfer`, `election-metadata` (an election description's nonce), `gate-invitations` (a gate invitation list), `group-roll`, `group-id`, `group-shard`, `group-manifest`, `group-common` and `group-result` ([Election groups](#54-election-groups)), `body` (a ballot body's address), `proofs-leaf` and `proofs-node` (the proofs tree a freeze binds, [Admission rules](#71-admission-rules)) |
| Hash, local or prover only | `csp-identity` (the CSP store key), `lattice-cdt` (the sampler table digest in the profile bytes), `complaint-hedge`, `stark-hedge`, `ballot-hedge` and `sumcheck-hedge` (prover-randomness hedges) |
| Signing | `organizer-request/create`, `organizer-request/close-at`, `organizer-request/extend`, `ballot`, `session`, `key-ceremony`, `ack`, `custody-nack`, `exclusion-report`, `ready`, `ready-progress`, `complaint-upload`, `freeze-ack-proofs`, `freeze-ack-sums` (freezes before protocol 14, verified only), `partial-aggregate`, `abstain`, `csp-credential`, `gate/invitations`, `organizer-request/group`, `organizer-request/group-amend`, `organizer-request/group-result` |
| Retired, never reused | `organizer-request/close` (a close over `election_id` alone), `counted-set` (the counted set as one list hash), `freeze-ack` (an ack without the commitment sums), `offer-check` (a warden's cache key of an envelope checked inside an offer) |

### 4.3 Ballot package

A package (version 8) has two forms with one 113-byte header, `version (1) || election_id (32) ||
voter_id (32) || nonce (32) || weight (u64 LE) || cast_at (u64 LE, unix seconds, bytes
105..113)`, so the voter's signature covers the weight and the cast time
([Ballot order](#64-ballot-order)).

- The **full form** is the header, then for each warden `ct_i` (1,088 bytes), `t0_i` (10,240) and
  `t1_i` (`8·nf`): `113 + ν·(11,328 + 8·nf)` bytes, 56,833 at ν = 5 and `nf = 2` and 189,553 at
  ν = 16 and `nf = 64`. The voter builds and submits it.
- The **public form** holds `cd_i = H("kem-ct", ct_i)` (32 bytes) in place of each `ct_i`:
  `113 + ν·(10,272 + 8·nf)` bytes, 51,553 at ν = 5 and `nf = 2` and 172,657 at ν = 16 and
  `nf = 64`. The two lengths differ by 1,056 bytes per slot, so they never coincide.

The voter submits the full form (`POST /batches`). The hub checks it, derives the public form and
the digest, and checks the voter signature, eligibility and (verified) the ballot proof against
them; it stores `ct_1..ct_ν` in a private table (`cts`), in the same transaction as the public form
it belongs to (log commit, quarantine), and offers, logs and serves the public form only. In an
envelope (version 2) `package` is the full form when submitted and the public form when offered,
logged or served: the hub rewrites `package` and changes nothing else, and the voter signature,
over the digest of the public form, verifies on both. The admission byte cap applies to the
submitted full form.

`pkgDigest = H("pkg-digest", public form)`. The voter's signature, the receipt, `D_b`, the
counted set, the ballot STARK's public value and its prover hedge all use it, and a party that
holds the full form derives the public form first (`full_pkg_digest`). Binding is transitive
through `cd_i`: two full packages with one public form give a `kem-ct` collision, and two public
forms with one digest a `pkg-digest` collision. A ballot proof alone does not detect a substituted
private ciphertext; the comparison `H("kem-ct", ct_i) = cd_i` that every user of a `ct_i` makes
first does (`check_share`, the complaint check). Which form a party parses comes from its context
and the trusted params, never from trying both. Each decoder is strict (exact length, canonical
field elements, no trailing bytes) and refuses the other form. A warden and the hub MUST reject
any other package version, envelope version (2), protocol version or params version (5) outright. The 40 profile bytes (profile id, `d`, rows, rank,
bound, σ and a digest of the table) are part of `ballot_rules`.

The other encodings are specified with their component: the ballot rules digest under
[Ballot rules](#86-ballot-rules), the complaint blob under [Complaint proving](#722-complaint-proving),
the credential under [Credential format](#121-credential-format) and the ballot STARK's public values
in [`STATEMENT.md`](crates/wardens-circuit/STATEMENT.md) "§Public values".

### 4.4 Election params and organizer requests

These encodings are little endian; `var(x)` is a u32 length followed by `x`.

- `canonical(params) = u8(version) || election_id || organizer_nonce (32) || u8(ν) || u8(θ) ||
  u8(q) || u8(nf) || u64(max_value) || u64(start) || u64(end) || u8(flags) || var(organizer_pk) ||
  eligibility || ballot_rules (32) || committee`, with `eligibility = 0x01 || census_root ||
  u32(census_size)` or `0x02 || csp_pk (1,952 bytes) || u32(max_voters)`, and the committee the ν
  warden ids in index order. `params_digest = H("params", canonical(params))`.
- `election_id = H("election-id", var(organizer_pk) || organizer_nonce)`, so the id names the
  organizer key. `warden_id = H("warden-id", slh_pk)` and `voter_id = H("voter-id", mldsa_pk)`.
- `census_root = H("census", u32(n) || voter_id_1 || u64(w_1) || ... || voter_id_n || u64(w_n))`
  over the entries sorted by strictly increasing voter id, `1 ≤ n ≤ 10^6`, every weight in
  `1..=2^32 − 1`.
- The organizer signs `canonical(params)` under `organizer-request/create`, `election_id ||
  u64(issued_at)` under `organizer-request/close-at` and `election_id || u64(tally_deadline)` under
  `organizer-request/extend` (unix seconds), all with its ML-DSA-65 key.
- An organizer asks a mail gate ([Gate](#127-gate)) to send invitations by signing
  `election_id || H("gate-invitations", u32(n) || var(email_1) || seed_1 || ... || var(email_n)
  || seed_n)` under `gate/invitations`, in request order, each address ASCII-trimmed and
  ASCII-lowercased and each `seed` the 32-byte voter key seed its link carries
  (`wardens_sdk::gate`).

`ElectionParams::validate` refuses: a version other than 5; ν outside `1..=16`; θ outside `1..=ν`,
or θ = 1 without `FLAG_ALLOW_THETA_ONE`; q outside `θ..=ν`; `nf` outside `1..=64`; unknown flags,
or flags without `FLAG_VERIFIED` (every election is verified, [Verified mode](#7-verified-mode));
`max_value = 0`; a voter cap outside `1..=10^6`; `max_value · N ≥ p`; `start ≥ end`; `end − start`
above `MAX_ELECTION_DURATION` (366 days) or `end` above `2^63 − 1`; an organizer key that is not
1,952 bytes; an `election_id` that does not recompute; a committee whose size is not ν, with a
repeated id, an id outside the caller's trusted list or two members with one key. At creation it
also refuses `end ≤ now` and `end > now + MAX_ELECTION_DURATION`.

### 4.5 Election metadata

An election may have a description: a UTF-8 JSON document of at most 32 KiB
(`MAX_METADATA_BYTES`) that the organizer binds to the election id by choosing
`organizer_nonce = H("election-metadata", document bytes)`. The id hashes the nonce and the
organizer signs the params, so the id fixes the bytes; the params and the wire are unchanged, and an
election without a description keeps a random nonce. The hub stores the bytes whose hash is the
nonce, once ([Explorer API](#135-explorer-api)); a reader recomputes the hash before showing them.

`Metadata` (`wardens_sdk::metadata`), version 3:

```json
{"v": 3, "salt": "<32 hex>", "title": "...", "description": "...",
 "layout": {...}, "groupSize": 4, "access": "links", "gate": "https://..."}
```

`groupSize` and `gate` are optional; a shard's description is `v: 4` with a required
`group: {"id", "shard", "shards", "attempt"}` ([Election groups](#54-election-groups)). An
election is one ballot mode, so a document describes one question: the election's `title` and
`description` are the question, and `layout` is one of four objects, tagged by `type`:

- `{"type": "single", "options": [{"title", "description"}, ...], "blank": true}` (`blank`
  optional, false when absent);
- `{"type": "multiple", "options": [...], "min": m, "max": M}`;
- `{"type": "ranked", "options": [...]}`;
- `{"type": "yesno", "statements": [{"title", "description"}, ...]}`.

Versions 1 and 2 and their `questions` list are gone: readers treat such a document as absent.
`groupSize` (1..=64) is a presentation hint, after Davinci's `groupSize`: it groups fields for
display, and no check reads it. `validate_metadata(bytes, policy)` takes the election's
`StarkElectionParams` (the policy), already checked against the signed params, and accepts a
document only if:

- the hash of the bytes is the signed `organizer_nonce`, the bytes are UTF-8 and parse as this object
  with no unknown or repeated key (in the document, its layout, options, statements and group),
  and `v = 3` without `group` or `v = 4` with it;
- in `v = 4`, `group.id` is 64 lowercase hex characters (the group id), `1 ≤ shards ≤ 1024`,
  `shard < shards`, `attempt` a u16 (0 for the original election, `k` for the k-th rerun), and
  `access` is not `open`; the election id then fixes its group, index, shard count and attempt;
- `salt` is 32 lowercase hex characters (16 random bytes, drawn by `build_metadata`, so two
  elections never share an id);
- every text is free of C0 and C1 controls and of the bidi controls U+202A-202E and U+2066-2069,
  descriptions may hold a line feed, and lengths in Unicode scalar values are: title 1..=120,
  description ≤ 4,000, option title 1..=120, option description ≤ 1,000, statement title
  1..=200, statement description ≤ 2,000;
- `groupSize`, when present, is 1..=64, and the layout's own bounds hold (the table below);
- `access` is `links`, `email` or `open`; `gate` is present exactly when `access = open`, an
  `http` or `https` URL of at most 256 bytes without credentials, query or fragment (a page
  served over https only uses an https gate); `open` goes with CSP eligibility and the others with a census;
- `policy.mode` equals the mode of the layout, field for field, with `weighted = false` and
  `cost_from_weight = false`:

  | layout | fields | min..max value | unique | e | min_value_sum | max_value_sum |
  |---|---|---|---|---|---|---|
  | `single`: one question, n options (2..=12), `blank` optional | n (+1 with blank, last) | 0..1 | no | 1 | 1 | 1 |
  | `multiple`: one question, n options (2..=12), `min..max` with `0 ≤ min ≤ max ≤ n`, `max ≥ 1`, no blank field | n | 0..1 | no | 1 | min | max |
  | `ranked`: one question, n options (2..=12) | n | 0..n−1 | yes | 1 | n(n−1)/2 | n(n−1)/2 |
  | `yesno`: k statements (2..=64) | k | 0..1 | no | 1 | 0 | k |

A document that fails is treated as absent: readers show `Field i` and say the description does
not match the election, never its labels. Readers that predate version 4 treat a shard's
description as absent. A reader shows a shard's group label only after a manifest with the pinned
digest, signed by the election's organizer, lists this election at this index (or an amendment
does); before that it says the election "claims a group (not confirmed)".

Readers (voting app, explorer, CLI, gate) fetch the policy, check it against the signed params, then
validate the description. The SDK refuses, before signing, a layout whose packing exceeds 24 lanes
(`PolicyError::Lanes`); at `N = 10^6` every layout above fits (64 fields take 22 lanes,
[Parameters and limits](#84-parameters-and-limits)). The voting app creates elections with `maxWeight = 1`.

`multiple` has no blank option: `min = 0` means "may select none", and the number of empty ballots
is not shown, since the tally cannot give it. `ranked` gives `n − 1` points to the first choice
down to 0; its result is points per option (a Borda count), never an instant-runoff or Condorcet
winner. `yesno` reports, per statement, the yes count and "did not approve" = counted ballots −
yes; the number is never labelled "No", since a ballot cannot tell no from blank. Several
independently constrained questions are not one election: an organizer runs one election per
question, or uses `yesno`.

Reading a tally (`decode_tally`) with `C` counted ballots of weight 1: every value is at most `C`
(`C·(n − 1)` for ranked) and the sum is `C` (single, blank included), `C·n(n − 1)/2` (ranked), or
within `C·min..=C·max` (multiple), or at most `C·k` (yesno). A document that fails is marked
inconsistent and shown as raw numbers. A share is `value / Σ` (single) or `value / C` (multiple),
none for ranked (points), for a sum of 0 or for an inconsistent result. The sum checks are
proven, not trusted: every ballot passed the ballot STARK, so a modified client cannot move an
option beyond what its mode allows ([What an election still trusts](#73-what-an-election-still-trusts)).

### 4.6 Verification code

A ballot's verification code is `base64url_nopad(0x01 || election_id || pkgDigest ||
params_digest)`: 97 bytes in 130 characters, short enough for a link fragment
(`wardens_sdk::ReceiptCode`). A decoder trims surrounding ASCII whitespace and accepts exactly 130
characters of the URL-safe alphabet, zero trailing bits and version `0x01`. A code is resolved to
a receipt before any check: the reader fetches the election's params, refuses the code
(`receipt_params_mismatch`, an incomplete check, never a refutation: the code is unsigned) unless
`H("params", canonical(params)) = params_digest`, and then runs the receipt check pinned to those
params, as with a receipt that carries them.

## 5. Eligibility

### 5.1 Census and CSP modes

The organizer-signed params fix who may vote, in one of two modes (`ElectionParams::eligibility`):

- **Census.** A closed list of `(voter_id, weight)` entries, fixed before the election exists.
  `voter_id = H("voter-id", voter_pk)` is the hash of the voter's ML-DSA-65 key and the weight is
  in `1..=2^32-1` (`MAX_CENSUS_WEIGHT`). The params carry a hash over the sorted entries and their
  number, so the census cannot change after creation. Weights are public: anyone can fetch the
  census (`GET /census`) and check it against the params.
- **CSP.** The params carry a credential service provider's ML-DSA-65 key and `max_voters`. A voter
  is eligible when its envelope carries that key's credential over its election id, voter id and
  weight ([Credentials (CSP)](#12-credentials-csp)). Voters can get credentials while the election
  runs. There is no list to inspect before voting, but every logged ballot carries its credential,
  so the set used is public afterwards. There is no census: `GET /census` answers 404.

### 5.2 Eligibility check

A ballot is eligible when its package names a voter id, the envelope carries that voter's key,
the voter signed the package digest, the package header binds the voter's weight (its census
weight or its credential's) and, in CSP mode, the envelope's `csp_sig` is the CSP's signature over
the election id, voter id and weight read from the package. One function checks all of it
(`wardens_protocol::admission::check_eligibility`): the hub at admission, every warden before it
acks a batch or stores one during catch-up, and `verify_verified_election`
for every logged package. So the hub can neither add a ballot nor alter one, nor swap a credential
for one of another weight, and eligibility does not rest on trusting it. The ballot proof is
checked against that weight, so a ballot proven for another weight is refused.

The checks run cheapest refusal first, and the first failure decides the error
(`AdmissionError`):

1. the envelope version (`Malformed`);
2. the package header: length, version and weight range (`Malformed`), election id
   (`WrongElection`);
3. the voter key length (`BadVoterSignature`);
4. `H("voter-id", voter_pk)` equals the header's voter id (`VoterIdMismatch`);
5. census membership (`NotInCensus`; a `csp_sig` in a census election is `Malformed`), or in CSP
   mode a `csp_sig` present (`NoCredential`) and 3,309 bytes long (`BadCredential`);
6. the header weight equals the census or credential weight (`WeightMismatch`);
7. `cast_at` in `[start, end + CLOCK_SKEW]` (`CastAtOutOfWindow`, [Ballot order](#64-ballot-order));
8. in CSP mode, the credential signature (`BadCredential`);
9. the strict parse of the package body (`Malformed`);
10. the voter's signature over the package digest (`BadVoterSignature`).

So `NotInCensus` and `NoCredential` come before `Malformed` for a bad body, and `BadCredential`
before `BadVoterSignature`. The ballot proof is checked after all of them.

### 5.3 Voter cap

Both modes have a voter cap `N`: the census size, or `max_voters`. At most `N` distinct voter ids
enter the log, and every bound on the tally relies on it: `max_value · N < p`, the packing slot
width and the aggregate norm bound.

- The hub checks it when it queues an envelope: near the cap, a voter with nothing logged, held or
  queued is refused `VoterCapReached` once the voters logged or held plus the new voters queued
  reach `N` ([Ingest queue](#65-ingest-queue)). The election worker checks it again when a batch
  is about to be offered: in position order, a voter id already logged, held in quarantine or met
  earlier in the batch passes; a new one passes while slots remain and is otherwise refused
  `VoterCapReached` alone, the rest offered. This worker offers one batch at a time, so concurrent
  submissions cannot pass the cap together, and the commit checks it once more. A held package
  keeps its voter's slot until it is rejected or dropped.
- Every warden refuses to ack an offer, and to store a caught-up batch, when the distinct voter ids
  of its committed batches before it plus those of the batch exceed `N`. Pending batches do not
  count, so every honest warden at one log head decides alike.
- The counted set (`wardens_protocol::tally::counted_set`) fails on a log with more than `N`
  distinct voter ids. A warden then signs no Ready, freeze ack, partial or abstain, and the SDK
  reports the election invalid.
- A voter id in the log never frees its slot: a revote takes none, and an excluded voter keeps its
  own. The first `N` voter ids to be logged take the cap.

The cap is a safety bound, not fair admission: a compromised CSP can fill the free slots with
valid ballots from keys it controls, and the hub chooses which valid voters reach the log first.
The organizer SHOULD size `max_voters` for the expected turnout with some margin; a larger cap widens the packing slots
(`B = bitlen(N · S_max)`), so an election may need more lanes ([Packing](#85-packing)).

### 5.4 Election groups

One election holds at most `MAX_CENSUS` voters. A larger electorate votes as a **group**: `S`
census elections, the **shards**, each an ordinary election with its own params, log and tally on
one hub, under one organizer key, one committee and one window. A group adds signed objects and
rules around the shards; no warden message, package or param changes, and wardens never see a
group (`wardens_protocol::group`, `GROUP_VERSION = 1`). Version 1 groups are census mode only: one
person would get one CSP credential per shard, so a decoder refuses any eligibility but `0x01`.

#### Group id and manifest

All integers are little-endian, `var(x) = u32(len) || x`.

```
common      = u8(ν) || u8(θ) || u8(q) || u8(nf) || u64(max_value) || u8(flags)
              || ν × warden_id || var(policy)
roll        = H("group-roll", u8(rule) || u8(0x01) || u64(start) || u64(end)
              || H("group-common", common) || u16(S) || S × (census_root || u32(size)))
group_id    = H("group-id", var(organizer_pk) || group_nonce (32) || roll)
shard_of(v) = u64_le(H("group-shard", var(organizer_pk) || group_nonce || voter_id)[0..8]) mod S
manifest    = u8(1) || group_id || group_nonce || var(organizer_pk) || u64(start) || u64(end)
              || u8(rule) || u8(0x01) || u64(roll_size) || var(common) || u16(S)
              || S × (census_root || u32(size) || election_id || params_digest || u8(n)
                      || n × var(hub_url))
manifest_digest = H("group-manifest", manifest)
```

- `common` is what every original shard shares: its wardens params, the committee in params order,
  and `policy`, the ballot mode and weight bound (`postcard(BallotMode) || u64(max_weight)`), 1 to
  512 bytes. `ballot_rules` differs per shard, since it depends on the voter cap. Groups are
  verified-only: `GroupCommon::decode` refuses flags without `FLAG_VERIFIED` and an empty
  `policy`; the encoding is unchanged.
- `rule` `0x01` (hash): shard `i` holds exactly the voters with `shard_of = i`. `rule` `0x02`
  (district): any disjoint partition. `roll_size = Σ size` for both. `shard_of` is keyed by the
  nonce, not by `group_id`, which depends on the partition. The organizer MUST draw `group_nonce`
  after the roll is frozen; nobody can check that: by trying nonces it can co-locate a few chosen
  voters, which with shards of 1,000 or more reveals nothing.
- The decoder (`GroupManifest::decode`) refuses: a version other than 1, an organizer key that is
  not 1,952 bytes, `start ≥ end`, an unknown rule, eligibility other than `0x01`, `S = 0` or
  `S > 1024`, a repeated election id, a shard of fewer than `MIN_SHARD_VOTERS = 1,000` or more
  than `MAX_CENSUS` voters, `roll_size ≠ Σ size`, under the district rule a smallest shard with
  `8 · S · size < roll_size`, a shard with no URL or more than 4, a URL that is not
  `https://host[:port][/path]` of at most 256 bytes without credentials, query or fragment
  (`http` on a loopback host only for readers run with a dev flag), a `group_id` that does not
  recompute, and trailing bytes.
- Up to 4 URLs per shard are mirrors or front ends of the one hub that keeps its log; readers try
  them in order.
- The organizer signs the manifest bytes under `organizer-request/group` (ML-DSA-65). A group is
  named everywhere by `(group_id, manifest_digest)`; the digest is published before `start`, and
  every link, receipt page and audit pins it. Several manifests can exist for one group id (other
  election ids, same roll): the pinned digest says which one is the group.

#### Rerun amendment and result

```
amend  = u8(1) || group_id || manifest_digest || u16(index) || u16(attempt) || prev_election_id
         || u8(prev_state) || u8(cause) || election_id || params_digest || u8(n) || n × var(hub_url)
result = group_id || manifest_digest || transcript
```

- An amendment, signed under `organizer-request/group-amend`, replaces the election at `index`
  (the original for `attempt = 1`, else attempt − 1, named `prev_election_id`) with
  `election_id`. `cause`: `1` failed (`prev_state` MUST be a `Failed` state), `2` no manifest at
  its hub by `start`, `3` closed early, `4` hub unavailable. `prev_state` is the replaced
  election's state code (`1` key ceremony, `2` ready, `3` closing, `4` tallying, `5` finished,
  `6`-`8` failed by ceremony timeout, tally timeout, inconsistency; `0` unknown). An attempt
  outside `1..=MAX_RERUNS` (3), an unknown cause or state, and `election_id = prev_election_id`
  are refused, and a reader refuses an amendment whose URLs are not all listed in the manifest:
  a rerun runs on a hub of the group.
- A shard that finished with its manifest is never replaced, whatever the cause (ruling R17):
  its tally is the group's.
- The rerun election has the census root and size of the shard and the common wardens params,
  flags included; it has its own window.
- `result`, signed under `organizer-request/group-result`, states a transcript the organizer
  computed ([Transcript](#transcript)); only a complete outcome has one.

#### At the hub

A hub stores what it accepted in `group_objects` (`election_id`, kind `manifest`, `amend` or
`result`, a reference, the group, shard and attempt, the bytes and the signature), written once and
kept through every purge, and the group a stored shard description (`v: 4`) claims in `group_claims`.

- `POST /v1/elections/{id}/group` takes a postcard `GroupPost`: a manifest, an amendment with its
  manifest, or a signed result with its manifest (at most 4 MiB). Signatures and the bindings
  are checked first, the census last, on the blocking pool, two at once per process; a request
  that waits more than 5 s for a seat is `Busy`. The clock is read again after the census check.
- A **manifest** is accepted when it decodes and verifies, its organizer is the election's, it
  lists this election at index `i`, the stored params have that params digest, census root and
  size, `start` and `end`, and the common wardens params (the policy part is the verifier's), the
  stored description is v4 with this group, `i`, `S` and attempt 0, and `now < start`; under the
  hash rule every census entry must have `shard_of = i` ("census not of this shard"). The same
  bytes again answer 200 at any time; other bytes are `Conflict`. A manifest that names `http`
  URLs is refused unless the hub runs with `group_loopback_http` (tests).
- An **amendment** is accepted by the hub of the rerun election (`id = election_id`) when that
  election's params have the amendment's params digest, the shard's census root and size and the
  common wardens params, its description is v4 with this group,
  index, `S` and the amendment's attempt, `now` is at least `group_amend_lead` (default 24 h)
  before its `start`, and its `end` is not before the manifest's; under the hash rule the census
  is checked as above. The hub stores the manifest and the amendment under it. The hub of the
  replaced election (`id = prev_election_id`) accepts it when that election is the shard's current
  attempt (listed at the index for attempt 1, else the election of attempt − 1 here), it did not
  finish with its manifest, and its stored state fits the cause: the stated `Failed` state; past
  its `start` with no manifest; a stored close request issued before `end − 60 s` (closed early);
  not `Finished` (unavailable). The hub keeps one amendment per group, shard and attempt: another
  one is `Conflict`.
- A **result** is stored under an election that holds that manifest, once per transcript, at most
  8 per election (`Conflict` beyond).
- `POST /batches` of an election whose stored description is v4 and that holds no manifest is
  refused `NotOpen` ("group not published"). `POST /close` of an election that claims a group or
  holds a group object is refused `BadRequest` ("shard of a group"): shards close at `end` only.
  `GET /result` and the explorer's result answer `NotFound` ("embargoed", explorer 4047) before the
  later of the election's `end` and its manifest's.
- Reads: `GET /v1/elections/{id}/group` gives the objects stored under the election, oldest first;
  `GET /v1/groups/{groupId}` every manifest and amendment the hub holds for the group, each once
  (empty when none). A second manifest under one group id is visible there, and the pinned digest
  says which one is the group.

#### Verification of a group

`wardens_sdk::group::verify_group(hubs, manifest, pinned_digest, trusted, opts)` checks a group
against the caller's trusted wardens. Only the manifest itself is an error (`GroupCheckError`: it
does not decode or verify, its digest is not the pinned one); every shard fault is reported and
the other shards summed.

1. The manifest is opened and its digest compared with the pinned one. The amendments of it are
   read from `GET /v1/groups/{groupId}` at every URL of every shard, `opts.parallel` at a time,
   within `opts.shard_deadline` as a whole; every URL that did not answer is listed in
   `unasked`, and a shard none of whose URLs answered is `Unavailable` with its census size.
2. Shards are checked `opts.parallel` at a time (default 4), each within `opts.shard_deadline`
   (default 30 min) over all its URLs; past it a shard is `Unavailable`, counted with its census
   size and reported with the attempts it had followed.
3. Per shard, the attempts follow the amendments: attempt `k` must replace attempt `k − 1`'s
   election; two amendments for one attempt, or one that replaces another election, are
   `Invalid(Amendment)`. Each replaced election is read at its hub (ruling R17): one that finished
   with its manifest is never replaced; for every cause but `unavailable` its hub must answer and
   hold the amendment under it; and it must show the cause: a stated failure served as that state
   (`Failed(Inconsistent)` only once it verifies as one), no manifest held, a valid close request
   served or observed before `end − 60 s` (closed early), not finished (unavailable). Otherwise
   the shard is `Invalid(Amendment)`. A rerun is reported with every election and state, and the
   warning `Amended(i)` names every shard that was rerun.
4. The final election is tried at each of its URLs until one serves a verified final state
   (covered, or closed early); otherwise the first URL's outcome is reported, with what each URL
   gave. A valid amendment held under the election that replaces it, which the chain did not
   follow, makes the shard `Invalid(Amendment)`. At a URL: the params must fit
   the manifest entry (original) or the amendment (rerun) and the common params
   (`check_shard_params`), the hub must hold a manifest byte-equal to the pinned one, the
   description must be a valid v4 one of the shard's policy naming this group, index, `S` and
   attempt, and the shard's served policy must bind its signed params and carry the group's
   ballot mode on every attempt (attempts are summed field by field) and, on an original
   attempt, the group's weight bound. Any mismatch is `Invalid`; a fetch error is
   `Unavailable`.
5. `verify_election_with` runs on the election (ballot proofs too when asked). `Finished` with a
   census that fits the hash rule (every entry's `shard_of` is the index, else
   `Invalid(Partition)`) is covered; `Failed(_)` is `Failed`; not closed yet is `Unfinished`; a
   verification error is `Invalid(Verify)`. A served close request issued before `end − 60 s`, or
   a watcher's observation of the shard closing, serving a final manifest, a result or partials
   before then, makes a covered shard `ClosedEarly`.
6. District rule: the covered shards' censuses must be disjoint. Their sorted 8-byte voter id
   prefixes are merged k-way; equal prefixes are compared in full on a fresh download that must
   match the shard's census root and size (else it counts as shared), and an overlap makes both
   shards `Invalid(Overlap)`.
7. `totals` sums, per field, the covered shards' tallies, each decoded with its own shard's
   packing, in u128 (lane sums of two shards cannot be added: a field's sum may carry out of its
   slot). `Complete` needs every shard covered; a `NoCrossCheck` shard counts, since every
   ballot in it is proven; otherwise `Incomplete` names every shard not covered with its census
   size (`voters_not_covered`) and `totals` is a partial sum, which the CLI and explorer label as
   such.
   Warnings: `SmallShard` under 1,000 counted ballots, and under the hash rule `TurnoutOutlier`
   for a shard whose turnout is more than 6σ (binomial) from the median shard turnout.
8. The transcript is computed in every case; only a complete outcome's is signable, and the
   outcome says whether a signed result served by a shard hub equals it.

`wardens_sdk::group::watch_group` polls every shard's current election from before `start`, and
reads the amendments again every round; it watches each election, a rerun included, until its own
`end − 60 s`, and records with its clock every amendment it saw and any election that is closing
or later or serves a final manifest, a result or partials early; its report is
`opts.observations`. A rerun posted after the watcher stopped needs a watch of its own. A hub that forwards the organizer's signed
close can drop it from the election info afterwards: an audit run after `end` alone cannot tell
an early close from a close at `end`, so only observers that watched before `end` detect one.

#### Apps

The voting app's link is `/vote/g/:groupId/:manifestDigest?hub=<hint>[&shard=<district index>]#<key>`:
the hint only reads the manifest, which counts with the pinned digest and its signature, and the
app follows only shard URLs that are hubs of the site. The explorer's group page shows the
manifest digest in full, says when it came from a hub rather than the reader ("hub-supplied, not
pinned by you"), contacts only hubs of the site unless the reader allows the others, and runs
`verifyGroup` with those hubs only. Not built yet, follow-ups next to AC7: the receipt page and
link carrying `groupId`, `manifestDigest` and the shard URL, and the explorer asking the shard's
hub for a receipt code (it names the shard and its hub).

#### Transcript

A group's final state is one digest that two auditors compare:

```
transcript = H("group-result", manifest_digest || S × (u8(code) || u16(attempts)
             || attempts × (election_id || u8(state)) [|| log_head || manifest_head
             || counted_digest || u32(len) || len × u64(tally)]))
```

`code` is `0` covered, `1` failed, `2` unfinished, `3` unavailable, `4` closed early, `5` invalid;
`attempts` lists the original election and every rerun of the shard in order, each with its state
code (`0` when unknown); the bracket is hashed for a covered shard only: its last log head, final
manifest head, counted-set digest (`counted_set_digest`) and tally.

## 6. Tally

### 6.1 Aggregate check

At the tally each warden publishes its *aggregate opening* `(S_i, R_i)` over the counted packages:
`S_i` is the sum of its shares per field modulo `p`, and `R_i` is the sum of its `r` vectors as
integers (4,608 signed 32-bit coefficients). Anyone holding the public commitments can check it.
They add up the `t0` and `t1` of that warden over the counted set, `T0` and `T1`, and test three
things, in this order: every coefficient of `R_i` is at most `count · 127` in absolute value (checked
on the integers before any reduction), `A · R_i = T0`, and `S_i = T1 − π(b · R_i)`. `count` is the
checker's own number of counted packages. The `S_i` are then interpolated like the shares in the
example.

Both the hub and every verifier (`wardens_sdk::verify_verified_election`) run this check once per published
partial, in every election, over a counted set they rebuild from the log themselves, with commitment
sums computed once per election while streaming through the packages. A partial that fails is
recorded with its reason and counts as absent, whatever its signature. A sum that opens the public
commitment sum is the honest one unless its warden holds a second opening of the same commitments,
which is a solution of the short integer solution problem (see [Security
contract](#151-security-contract)).

### 6.2 What if wardens are down?

A warden can be down, slow or restarting at any time. The table shows what each stage needs.

| Stage | What the stage needs | Wardens that may be down | If more are down |
|---|---|---|---|
| Creating the election | Every committee warden connected to the hub | 0 | The hub refuses with `CommitteeNotConnected`. Nothing is created |
| Key ceremony | A signed key from all ν wardens within `ceremony_timeout`. A warden that reconnects in time gets the request again | 0 at the deadline | `Failed(CeremonyTimeout)`. Wardens destroy their seeds after `end + MAX_TALLY_DEADLINE`. Create a new election |
| Voting | q custody acks per batch within `ack_timeout` | ν − q | The offer fails and the log is unchanged. The election stays `Ready`, its ballots stay queued and the hub offers them again with backoff ([Ingest queue](#65-ingest-queue)) |
| Close | Ready messages. The hub freezes the exclusion set when all ν are in. After `report_timeout` it freezes as soon as r are in, once every missing warden is down, refused or silent, at the latest at `ready_deadline`; then r freeze acks | ν − r | The hub keeps waiting. With too few at `tally_deadline`: `Failed(TallyTimeout)`, no tally |
| Tally | θ partial sums | ν − θ, counting abstains | `Failed(TallyTimeout)` at `tally_deadline`, no tally. Fewer than θ published sums reveal nothing about the votes |
| After the tally | Nothing | Any | The result stands. A warden destroys its seed, and deletes its own ciphertexts with it, when it learns the result after an authorized close, which a warden that missed the close checks from the organizer's signature or `end`; at the latest at `end + MAX_TALLY_DEADLINE`. The hub deletes every private ciphertext with the terminal state ([Custody](#25-custody)) |

What a warden does when it comes back:

- It restarts from its sqlite database and its seed file, reconnects to the hub (retrying every
  100 ms to 5 s) and asks for the state of each open election. It repeats that poll every 30 s.
  A poll, catch-up or ciphertext repair that gets no answer from the hub (no connection, a
  failed send or read, no session), or its `Unavailable` while it starts or stops, is logged at
  `warn` once per outage, on its first failure whatever the election, then at `debug`; the first
  answer after it logs `hub reachable again after <s>s` at `info`. An answer the warden cannot
  use (another status, too large, not decodable) is logged at `warn` each time. An election whose seed is destroyed is
  never polled.
- During voting it catches up. It asks for the log entries after its own
  (`GET /v1/elections/{id}/log?from=<local count>`) and downloads the batches it missed from the
  hub (the public form), and before storing anything it checks the key set, the chain of log heads
  from its own head, every certificate and the bytes of every batch against `D_b`. A batch it holds
  pending whose `D_b` and previous head match the verified entry is committed from its own bytes,
  with no download. A hub that ignores `from` answers the whole log, which the warden accepts once
  its prefix equals the local log; a suffix that does not start at the local count and head is
  refused. A warden already synced on its session that is a few batches behind (at most 3) waits
  once for the `BatchCommitted` push, at most `commit_wait` (60 s, twice the default
  `ack_timeout`), then fetches the entries; a fresh session fetches at once. Its own ciphertext of each package comes
  over its authenticated session and must hash to the package's `cd_i`; a missing or wrong one
  stores nothing of that batch, blames no voter, and the next poll asks again
  ([Custody](#25-custody)). It sends no ack for batches that are already in the log, and it acks
  new ones as usual.
- A warden that lacks its own ciphertext of a counted package refuses the freeze ack and the tally
  until it holds it: missing ciphertexts cost liveness, never an abstain or a sum over fewer
  packages.
- At the close it catches up first, then signs its Ready. A Ready that arrives after the freeze is stored
  but never changes the exclusion set. If that warden cannot open a counted package, it abstains.
- After a close before `end`, a warden that missed `TallyStart` refuses a freeze request,
  which carries no close signature, until its next poll (every 30 s) reads the organizer's signed close from
  the election info (`GET /v1/elections/{id}`) and binds the manifest.
- It never signs a second partial sum. The signed message is written to the database before it is
  sent, and after a crash the warden sends the stored bytes again.
- `MAX_TALLY_DEADLINE` (24 h) after the election's end time the warden destroys its seed, whatever
  the hub says or whether it answers. An election not tallied by then can no longer be tallied.
  This expiry runs on its own timer, apart from the election queues, so no flood of messages
  delays it; no use of the seed starts after it, and a complaint proof already running may finish.

### 6.3 What the hub can and cannot do

There is one hub and no replica. While it is down, nothing moves: no ballots are accepted and no
tally is computed.

A crash loses no committed data. The hub keeps everything in sqlite and resumes every open election
when it restarts. The final manifest and the exclusion set are written once and never recomputed,
so a restarted hub serves the same bytes as before. Wardens reconnect on their own. A ballot the
hub answered `Queued` is in its database: a batch that was still collecting acks is offered again
in the same order, so with the same `D_b`, and no client sends anything again
([Ingest queue](#65-ingest-queue)). The timers run on the
wall clock from stored timestamps, so a hub that stays down past `ceremony_timeout` or
`tally_deadline` fails the election when it comes back.

The design assumes the hub is honest. A hub that misbehaves is still limited:

| A misbehaving hub cannot | Why |
|---|---|
| Open a package or learn a share | It holds no ML-KEM key, seed or opening |
| Have a warden blame a voter for a ciphertext the hub altered, swapped or withheld | A warden checks the count of its own ciphertexts and `H("kem-ct", ct_i) = cd_i` before it opens, stores or caches anything; a mismatch is the hub's fault, refused without a NACK or complaint ([Custody](#25-custody)) |
| Forge a warden key, custody ack, Ready, complaint, partial sum or abstain | Each one carries an SLH-DSA signature that is checked against the local trusted list |
| Swap in its own wardens or KEM keys, or another committee, θ or census | Voters and wardens verify the key set against their local list, and the params against the organizer's signature: the hub cannot pick another committee even from the trusted list. A warden also checks that the set holds its own key |
| Change or reorder a batch after the wardens recorded it as committed | Each warden recomputes the log head from its own copy and refuses a manifest that does not match (until the purge after its seed destruction, [Retention](#137-retention)). A certificate binds a batch to its position, but before that position is committed an honest warden also acks a replacement batch offered for it. So the hub alone can collect valid certificates for two different batches at the same uncommitted position and show either one to outsiders |
| Close an election before its end, or poison a warden's manifest binding | A warden accepts a close only with the organizer's signed close request, issued from `start` on and at most `CLOCK_SKEW` ahead of its clock, or from `end − 60 s` on, and binds a manifest only once its own log reaches it. A close signed before `start` is never valid, so an old close cannot be replayed. An honest hub refuses the organizer's close of a shard of a group ([Election groups](#54-election-groups)); wardens do not know groups, so a hub that forwards one is caught only by observers |
| Make a warden destroy its seed while the election can still be tallied | A terminal state destroys a seed only after an authorized close (accepted here, signed by the organizer, or from `end − 60 s`), or past `end + MAX_TALLY_DEADLINE` |
| Get a second partial sum from a warden | A warden binds to the first manifest and freeze it accepts. A different one gets `ConflictingTallyInput`, and the warden publishes nothing more for that election |
| Publish a tally that the partial sums do not give, or an exclusion set that the signed Ready messages and complaint proofs do not give, without `verify_election` failing | The verifier recomputes both from the signed messages |
| Add a ballot for a voter outside the census or without a credential, or for a voter who did not sign it, or alter a signed one | Every warden checks each package's census entry or credential and its voter's ML-DSA signature over `pkgDigest` before it acks a batch, and before it stores one during catch-up; every verifier checks them for every logged package |
| Log more than `N` distinct voters, or swap a logged credential for one of another weight | Every warden refuses a batch over the voter cap; the package binds the weight, so another credential's tuple does not match it; every verifier checks both |
| Get a package without a valid ballot proof, or one proven for another weight, acked or stored by a warden | Every warden checks every package's proof with its own validator and the voter's weight before it acks a batch, and before it stores a batch during catch-up. The proof binds `e` and the package digest |
| Get a sum over a counted set that no honest warden checked, or over two different counted sets | Each warden recomputes the counted set and acks one freeze, and publishes only under a certificate of r acks; two certificates would need an honest warden to ack twice |
| Exclude an honest package | An exclusion needs a valid complaint proof, which an honest package does not have; hub, wardens and verifiers check every complaint |
| Count a wrong sum, in any election | The hub and every verifier check each published aggregate against the commitment sum of the counted set they rebuild from the log; another opening of the same commitments needs an MSIS solution (see [Security contract](#151-security-contract)) |
| Replay a voter's earlier package after a re-vote | Every warden refuses a batch with a package digest or `(voter_id, nonce)` already in its stored log, and a package logged late still loses to the voter's later `cast_at` ([Ballot order](#64-ballot-order)) |
| Keep custody open past the window | Every warden acks no offer outside `[start − 60 s, end + 60 s]` of its own clock, except, after `end + 60 s`, an offer whose every body it verified before then (re-admission of a held package, [Admission-time complaints](#721-admission-time-complaints)); and it refuses a package whose `cast_at` is outside `[start, end + CLOCK_SKEW]` |

| A misbehaving hub can | Effect |
|---|---|
| Stop or stall the election | No result. The hub is trusted for liveness |
| Lose, withhold or alter a warden's private ciphertexts | Liveness only. That warden can neither open nor complain and acks no freeze or tally until it holds them; once fewer than r wardens hold every counted package's ciphertext, the election fails. No ballot is excluded and no sum is wrong |
| Keep the private ciphertexts, or their key, after the terminal state | Their privacy toward a later breach of the hub rests on its deletion of the key ([Privacy](#153-privacy)) |
| Refuse or delay ballots | Censorship. A ballot the hub answered `Queued` and never offers stays `Queued` in its voter's status, which shows it |
| Submit a voter's held, never-logged ballot late | It counts only if its `cast_at` is the voter's latest; a voter overrides it by casting again ([Ballot order](#64-ballot-order)). An honest hub refuses it once a later ballot of the voter is logged or held |
| Choose which batches enter the log, and which Ready messages make the freeze | It shapes the counted set |
| Shrink the counted set to one ballot | The tally then equals that ballot. An election excludes only proven-bad packages, so the hub can shrink the counted set only by censoring batches before they are logged, until `end` unless the organizer closes earlier |
| Keep a warden's Ready or complaints from reaching the freeze | Packages that only that warden proved bad stay counted (it abstains); only provably bad packages move (see "A late option on a bad ballot" under [What an election still trusts](#73-what-an-election-still-trusts)) |
| Keep an honest package out with a lying NACK (a dishonest warden) | It is held at most `quarantine_timeout`, then offered again (alone if NACKed again) until logged, and the close waits for it. One warden holds at most `max_held_per_warden` packages at once, one NACK per batch acts, and with `max_unproven_nacks` packages logged without its complaint its NACKs are ignored until late proofs reverse those strikes; a "complaint" that fails refuses it from then on |

Three mechanisms carry the "cannot" table. Every warden message is signed. The keys those
signatures are checked against come from local config, never from the hub. And there is the
publish-once rule: each warden publishes one partial sum per election and the hub stores one
manifest and one exclusion set, because two sums over counted sets that differ by one ballot would
reveal that ballot's share.

### 6.4 Ballot order

A voter may cast several ballots. Its *final* package is the one with the highest
`(cast_at, batch_no, position)` (`LoggedPackage::rank`), where `cast_at` is the unix time the voter
put in its package header and signed. The counted set is every voter's final package minus the
exclusion set; an excluded final package restores no earlier one. Every party computes it the
same way from the log: the hub, every warden and every verifier.

- Every party refuses a package whose `cast_at` is outside `[start, end + CLOCK_SKEW]`
  (`CastAtOutOfWindow`, `CLOCK_SKEW` = 300 s). Params with `end + CLOCK_SKEW` above `i64::MAX` are
  refused (`Duration`), so every `cast_at` the hub and the wardens store as an i64 is the signed
  value the SDK ranks. The hub at admission and a warden at custody also
  refuse a `cast_at` more than `CLOCK_SKEW` ahead of their own clock. Catch-up and verifiers apply
  the window only, since a logged batch is checked after the fact.
- The SDK sets `cast_at` from the machine clock, clamped to `[start, end]`. A voter whose clock runs
  more than 300 s ahead is refused.
- The hub refuses a package whose `cast_at` is below the latest `cast_at` of the voter's logged,
  held or queued packages, or of an earlier package of the voter in the same batch, since it could
  never be counted: `CastAtBehind { min }` carries that latest `cast_at`. A tie passes, and of two
  logged packages cast at the same second the later logged one counts. Before any signature check
  the hub compares with the logged packages only (they are public); the enqueue transaction adds
  the held and queued ones, the worker checks the logged and held ones again before the offer, and
  the commit refuses again any package its voter's logged ones outrank.
  So a voter whose device clock runs behind its earlier ballot, or who revotes right after a
  coercer logged a ballot dated `CLOCK_SKEW` ahead, is told, not silently outranked. The SDK
  (`cast_ballot`, `Voter::cast`) signs the ballot again once, cast at `max(clock, min)`, and
  submits it; `SdkError::cast_at_behind` reads the bound. A coerced ballot dated past `end` stays
  beatable: the retry may be cast up to `end + CLOCK_SKEW`.
- A held package ([Admission-time complaints](#721-admission-time-complaints))
  is dropped by a package of the same voter whose `cast_at` is at least its own, held or logged.
  With the rule above every package the hub takes supersedes the voter's held one, so a voter has
  at most one held package. A package NACKed after a later package of its voter in the same batch
  was held is dropped at once.
- Logging order does not decide. A held older ballot that is logged late does not replace the
  voter's later one. Whoever holds a signed ballot that was never logged (the hub, or a sequencer)
  can still submit it until the window closes, and it counts if no later ballot of that voter is
  in the log. The voter overrides it by casting again.

### 6.5 Ingest queue

The hub keeps every ballot it accepted and has not logged yet in a durable queue, in its own
database: table `ingest_queue`, one row per envelope, in arrival order per election (`seq`, from
`elections.next_seq`). A row references the envelope's body (below) and keeps its `head`, the
package's length and `bytes`; its ciphertexts go to `cts`, masked under the election's key
([Secrets and backups](#154-secrets-and-backups)), in the same transaction, like a logged or
held package's, and no other table holds one ([Custody](#25-custody)). A row leaves the
queue in the transaction that logs it (`commit_batch`), holds it in quarantine, or refuses it; a
refused row's ciphertexts go with it and `ingest_refused` records why (an `AdmissionError`), for
the status route. The triggers keep the invariants: a row is inserted only while its election is
`ready` with no organizer close accepted (`ingest_queue_open_only`), the transaction that records
`Finished` or any `Failed` state deletes the election's rows, and `elections.queued_rows`,
`queued_bytes` and `queue_head` (the lowest `seq` still queued, `next_seq` when none) follow every
insert and delete.

**Storage.** Each envelope is written once, as one file. Only the enqueue task and the writer (the
one connection that runs every transaction) give a file its address, and only the writer unlinks
one. A body is the public form as admitted (`postcard(BallotEnvelope)` with
`validity_proof` None, so it keeps its version byte) followed by its ballot proof, at its address
`H("body", bytes)`: the file `<data-dir>/bodies/<election hex>/<aa>/<body_hash hex>` (`aa` its
first byte), which holds exactly those bytes; hub.db holds none of them. A `ballot_bodies` row
holds the address, `len`, `env_len` and `proof_purged`, one row per address and election
(`UNIQUE (election_id, body_hash)`; a row without an address is refused). The request handler
writes each admitted envelope to `<election>/tmp/<body_hash hex>.<random>` and fsyncs it before it
hands the job to the writer, and masks its ciphertexts with the election's key, read beside the
writer (it never changes while the election is live, and the writer stores no row of an election that
is not; it masks again itself what was not masked under the stored key): on up to 8 threads per request and 16 hub-wide (each holds one body
copy, at most 4 MiB, outside the body budget), every file fsynced before the job leaves and each
staged file paired with its own row by position, never by completion order; a request whose
staging fails unlinks what it wrote. A 125-body request of 490 KB bodies stages in about 20 ms
instead of 70 to 80 ms. Staging an election's first body also creates its 256 `<aa>` directories
under one fsync, once per process, so the writer creates none under its transaction. The enqueue
task collects a group and, before it asks for the writer, notes the group's addresses as
unlogged (below), hard-links each temporary file to its address (a file already there, of a deleted
row or a live one of the same bytes, is replaced by a rename, so a reader never finds the address
empty) and fsyncs each touched directory once (16 at once, sharing device flushes). So every file
is durable at its address before the transaction that inserts its row begins, and the writer does
no file work for it but one lookup per inserted row: only the writer unlinks, so a file found
there stays until the commit, and one that a drained unlink of a deleted row (below) took since is
linked again and fsynced inside the transaction. That is also what the writer does for the whole
group when a link or an fsync failed before it (it relies on the filesystem stopping on a failed
journal write, as ext4 and XFS do: a second fsync alone can succeed after a failed one). The 202
follows the commit. Then, still on the
writer, each address of the group that no row holds with its proof is unlinked (a refused row, a
job that failed, a package logged and purged). Off the writer, once the group is answered, the
enqueue task fsyncs the directories of those unlinks, and only then removes each temporary file by
its own name. A crash at any point before that leaves the temporary files, by which the start-up
clears the same addresses in the same order; a group the writer never took, because the hub
stopped, or one with an address that could not be cleared or fsynced, keeps them for the same
reason. When a transaction rolls back (also the group's, before each job is tried
alone), each address it linked itself is unlinked unless a row holds it. An
`AFTER DELETE` trigger lists a deleted row's address in `body_unlinks` in the same transaction;
after every writer job, before the next, the writer unlinks each listed file (and its `.env`)
unless a row with that address exists again, fsyncs the directories and deletes the entries, at
most 4,096 entries a job; what is left (a terminal state's queue) drains a chunk at a time
between jobs. A
queue row, then the log row (`log_packages.body_id`) or the quarantine row that takes the package
over, references the body, and each keeps `head` (the header and `cd_1..cd_ν`, what the explorer
reads) and `pkg_len`; `commit_batch` takes each package's reference from its queue row, or for a
re-admitted package from its held row, fails (`Corrupt`) without one or without the package's ν
ciphertexts in `cts`, and writes no body. A body has exactly one referencing row, enforced by
triggers: a body goes in the transaction that deletes or clears its last reference (a refusal,
the close drain, the terminal state's queue deletion, a hold dropped on arrival, a held package
dropped, re-admitted after its log row took the body, or deleted by the purge). A row is never
updated but by its proof purge ([Retention](#137-retention)), which a trigger allows once, on a
terminal election that purges: the purge task writes the envelope to `<body_hash hex>.env` (temporary
file, fsync, rename, directory fsync), then one transaction sets `proof_purged = 1` and `len =
env_len`, which lists the address, and the writer unlinks the body file after the commit. A held
package keeps its body when rejected, ballot proof included, until the purge. `elections.body_rows`
and `body_bytes` follow every insert, delete and purge: the bytes on disk in the body directory.
The ciphertexts of a body go with it: `cts` holds one row per package and member in a rowid
table, appended in arrival order and found by `body_id` (`cts_by_body`), deleted with the body
(`ON DELETE CASCADE`) and by election in the purge that follows the terminal state (`cts_by_election`), so storing a
ballot's ν ciphertexts appends them instead of rebalancing a leaf per ballot; rows of packages
logged before schema 20 have no body and are found by digest (a partial index). Every reader
reads a body by `(election_id, body_hash)` through the body store: the whole file, or the
envelope as its first `env_len` bytes or its `.env` file; `GET /batches/{n}/packages` copies each
stored envelope into `postcard(entry) || varint(k) || envelopes` without decoding it. The hub keeps
in memory the addresses of the bodies of queued and held packages (the unlogged set), and those of
the enqueue group in progress from before their files are linked until its addresses are cleared: the writer
adds an inserted row's and drops it after the commit that logs or deletes its row
(a temporary trigger of the writer's connection notes the logged ones), and the start-up rebuilds
it from the queue and the quarantine. The writer's connection keeps its statement journals and temporary
tables in memory (`temp_store = MEMORY`), set before the hub serves: a journal holds the pages a statement
changes, ciphertexts among them, and would otherwise go to a file in the system's temporary directory (about 100 MB for
a group of 155 ballots at ν = 10). So no statement of the writer may change an unbounded number of rows if a
trigger or foreign key can abort it: the terminal state deletes the queue 128 rows at a time (and the
ciphertexts of an election without a key 8,192), in its one
transaction, and the others are bounded by a batch, a request or a purge step. Its sorts are in memory as well, and
bounded the same way. The voters' rate limits are in
memory too, about 170 bytes for each voter whose bucket is not full; SQLite reuses that memory but does not give it back. Measured on the hub's host (8 readers, 300 bodies/s), one
file per body keeps the `202` at p50 7.4 ms, p99 141.7 ms and max 536.6 ms, the writer's hold
at p99 80.5 ms, and a start-up stats 10^6 files in 0.87 s. Reads do not hash a body; one that
does not decode fails the read that decodes it and counts in `body_corrupt_total`, and a queued
or held one is refused like a package with damaged ciphertexts. The worker hashes the package of
each queued or held body it loads (one BLAKE3 of the public form, off the writer): one that is not
its row's `pkg_digest` counts in `body_corrupt_total` too and is refused `CustodyRefused` (a held
one is not offered), as the digest-only offer would otherwise put damaged commitments into the
hub's sums and fail the freeze. Before the hub serves, the
start-up unlinks, for each file left in a `tmp/`, the address it names unless a row holds it with
its proof, fsyncs those directories, then removes the files; drains `body_unlinks`; and checks that the file of every queued and held
row exists with its `len`: a row that fails is logged at `error`, counted in
`body_corrupt_total` and refused `CustodyRefused` (a held one is dropped). After it serves, a
background task compares the body directory with the table, as `--check-bodies` does, logging
and counting what differs: one election at a time (live ones first, then terminal archives, then
body directories of no election), so its memory is one election's rows, its reads paced at
`--body-check-rate` (64 MiB/s, 0 unpaced) so a restart does not take the disk from ingest, the
pages of a terminal election's files dropped from the page cache after reading, and repeated every
`--body-check-period-secs` (86,400; 0: at start only), so a hub that never restarts still
checks. The writer never runs SQLite's automatic checkpoint
(`wal_autocheckpoint = 0`, a WAL hook): a checkpoint task with its own connection, polling every
100 ms, runs a `PASSIVE` checkpoint once the WAL holds 64 MiB not yet checkpointed; under steady
writes `PASSIVE` never lets the WAL start over, so once it holds 256 MiB the task follows its
`PASSIVE` with a `RESTART` as a writer job between two transactions, which copies only what came
since and makes the next commit start the WAL over (`wal_restarts`); after a writer job the
writer forces a `RESTART` only when the WAL passes 512 MiB (`wal_forced_checkpoints`), at most one
per 5 s. A `RESTART` never waits for a reader: it runs with a busy timeout of 0 (the writer's
10 s is restored after it), a busy one is tried again 5 s later, and each checkpoint's result
refreshes the WAL size the task reads, so an idle hub runs no checkpoint. A transaction that erases
something (below, [Secrets and backups](#154-secrets-and-backups)), a finished purge and every start
owe the WAL a truncation: the task runs a `PASSIVE` checkpoint and then, as a writer job, a `TRUNCATE` that waits
100 ms for readers in its first 6 attempts and 1 s in the next 12, 5 s apart; after them it first
takes the four readers of the protocol API, then the four of the election workers, each once its read
ends, and waits 10 s. It repeats that every 60 s until one succeeds, logs
at `warn` once a minute while it is owed, and `walTruncateOwedMs` of the metrics gives its age.
`wardens-hub --data-dir <dir> --check-bodies [election]`,
offline and read-only, decodes every referenced body's envelope (of one election or all),
compares its package's `pkg-digest` with its row's, checks that each body has exactly one
referencing row and that no ciphertext row outlives its body, hashes every unpurged file
against its address and `len`, checks the length of every `.env` file against `env_len` (a
purged envelope is covered by its package digest), lists files with no row and rows with no
file, and exits non-zero if anything fails. A body is never repaired in place: a damaged one is
repaired by restoring the data directory, within the rules of [Secrets and
backups](#154-secrets-and-backups).

**Submission.** `POST /v1/elections/{id}/batches` carries a `SubmitBatch` of 1 to `max_batch`
envelopes and the header `wardens-protocol: 14`; without it, or with another value, it is refused
400 `ProtocolVersion` before the body is read, so a client that expects another answer stores
nothing. The hub then checks, cheapest first: the election takes ballots now (`ready`, no
organizer close, `start <= now < end`), the election's and the hub's queue caps from counts it
keeps in memory (503 `Busy` with a random 2-5 s `Retry-After` over a cap, before the body is
decoded), the body caps of [Limits](#155-limits), the path's election id and the envelope count
from the first bytes of the body, and the election's queue cap again with that count, so a request
the queue has no room for costs no signature check. The id and the count are read under a 64 KiB
share of the body budget within 10 s; a wrong id, a count of 0 (`EmptyBatch`) or one over
`max_batch` (413 `BatchTooLarge`) is answered without taking the budget for the rest (a body that
passes gives its share back before it waits for its whole declared length, so two large bodies
never hold each other's room), whose bytes
are read and dropped (while they keep coming at least every 500 ms, within `body_read_timeout`),
so an HTTP/1 client still uploading reads the answer rather than a reset. Once decoded, a request
whose envelopes without their proofs pass `MAX_BATCH_BYTES` (`batch_public_bytes`) is refused 413
`BatchTooLarge` before admission; the proofs count only against the body caps. Each admitted
envelope is stored as one body at its address `H("body", bytes)` (one per address and election,
[Admission rules](#71-admission-rules)), and its queue row keeps both sizes: `bytes`
(`envelope_bytes`, what the queue caps count) and `env_bytes` (without the proof, what a batch's
`MAX_BATCH_BYTES` counts).

**Close-time admission.** Within `--close-guard-secs` (300 s) of the scheduled `end`, a request is
refused 503 `Busy` when the election's queued and offered rows plus its envelopes exceed
`c × (end + close_drain − now − t_batch)`: `c` is the rows the election logged per second over its
current busy period (from the earlier of its previous commit, when a batch formed within a second
of it, and the batch's formation), at least `--close-guard-floor` (20/s), and `t_batch` its last
custody round. Under `--batch-interval-ms` over 1 s a batch that does not fill forms more than a
second after the previous commit, so each such batch starts a new period and `c` is its rows over
its own round, nearer the rate the drain reaches. Before a batch is logged after start-up there is no `c` and nothing is refused.
The same cap is checked in the enqueue transaction, so concurrent requests cannot pass it
together, and the `Retry-After` of a refused batch never points past `end`. It is best effort: a
slower round, the shared capacity of other elections or an organizer's early close (not
predicted) can still leave rows to the drain, which then refuses them `ElectionClosed` after the
voter got a 202. The
counts follow every enqueue and every worker transaction that takes rows out of the queue, and are
read again every second while a queue is at a cap. Each envelope whose
header names this election and whose key matches its voter id is looked up by its package digest
and `(voter_id, nonce)`, with no signature check: the same package logged is `AlreadyLogged
{batch_no, position}`, the same package queued is `AlreadyQueued {seq}`, a package ever
quarantined is refused `DuplicatePackage`, the voter's nonce under another digest in the log, the
quarantine or the queue is refused `ReusedNonce`, and a `cast_at` below the voter's latest logged
one is refused `CastAtBehind`. The others go through admission ([Eligibility
check](#52-eligibility-check), and the ballot proof) under one of
`available_parallelism` hub-wide admission seats, waited for at most `--admission-wait-ms` (5 s)
before `Busy`; a repeat within the request is `DuplicatePackage` or `ReusedNonce`. The admitted
envelopes go to one enqueue writer, which commits up to 1,024 rows, 64 MiB or 5 ms of arrivals
from all requests in one IMMEDIATE transaction; if it fails, each request's envelopes are committed
in a transaction of their own, so one request cannot fail the others. Once a minute the writer
logs at `info` its group commits (`enqueue_groups`, one fsynced transaction each), their rows
(`enqueue_rows`) and the p95 and the maximum of their wait for the writer mutex
(`writer_wait_ms_p95`, `writer_wait_ms_max`), and the time spent linking and fsyncing their bodies
before it (`link_ms`). The enqueue transaction decides every outcome: it
repeats the lookups above against the log, the quarantine and the queue, refuses a voter with
`max_rejected_per_voter` rejected packages (`TooManyRejected`), a `cast_at`
below the voter's latest held or queued one (`CastAtBehind`), a voter with
`--max-queued-per-voter` (2) envelopes queued (`VoterQueueFull`), and near the voter cap a new
voter once the voters logged or held plus the new voters queued reach `N` (`VoterCapReached`). A
per-key limiter bounds how many packages one voter key can get into the log: a token bucket per
voter key and election of `--voter-burst` (10) tokens, refilled one per `--voter-refill-secs` (60),
each queued row taking one, refused rows none. An envelope whose key has no token left is refused
alone, `VoterRateLimited { retry_after_ms }` with the wait for that key's next token, and the
request's other envelopes are judged as usual, so a flooding key never holds back the honest
voters a sequencer batches with it. `VoterRateLimited` is the last `AdmissionError` variant, so
the indices of the others are unchanged; a client built before it fails to decode only an
answer that holds it. The default lets a voter override a coerced
ballot ten times at once and once a minute after that, while one key cannot fill the disk; the
buckets live in the writer's memory only, so a restart refills them, and `--voter-burst 0` turns
the limiter off. Once
the election stopped taking ballots it stores nothing and answers the whole request `NotOpen`,
unless an envelope of it is already logged or queued: then each envelope gets that outcome or
`Refused { ElectionClosed }`, so a resend still learns where its ballot is. It answers `Busy` if
the request would pass a queue cap. An accepted envelope is inserted (`Queued {seq}`) with `ON
CONFLICT DO NOTHING`, its ciphertexts go to `cts`, and any refusal record of its digest is
deleted. The hub answers 202 with `SubmitResponse { outcomes }`, one `SubmitOutcome` per envelope
in request order, only after that transaction commits; a request whose every envelope is refused
is answered 202 too. A crash before the answer leaves the client to send again and be told
`AlreadyQueued`.

**Batches.** Each election's worker forms batches from its queue, one in custody at a time, and
only while at least `quorum_q` committee members are connected. After each enqueue commit the
worker announces the new rows to every connected member (`EnvelopesAvailable`: package digest,
`body_hash`, length and `seq` of each row in `seq` order, with `first_seq` the oldest unlogged
row), at most
`MAX_ANNOUNCE_ITEMS` (1,024) rows a push and `MAX_PUSHES_PER_SEC` (4) pushes a second per member,
never a row at or past `first_seq + ANNOUNCE_WINDOW`, also while a batch is in custody; a member
that connects gets the unlogged rows inside the window again. An announcement is a hint: it is
queued only while the member's session queue keeps 8 free slots, else dropped and counted, so it
never displaces an offer or a commit nor closes a session, and no answer is awaited. A member's
`EnvelopesChecked` marks each row announced to it as verified, or failed with its code; digests not
announced to that member are ignored. The marks live in memory only (a restart costs the ready
wait) and go with the row when it leaves the queue. After a failed offer, or after a
restart, the rows marked `offered` are offered again in the same order (`batch_pos`), so `D_b` is
the same and a warden that acked it sends its stored ack. Otherwise the batch is the longest run of
the oldest `queued` rows, in `seq` order with no gap, each verified by at least q connected members
(not necessarily the same ones), up to `max_batch` and `MAX_BATCH_BYTES` (`envelope_bytes` of the
public form, the `bytes` column); if the oldest row is not verified by q members `--ready-wait-ms`
(2 s) after its announcement, the oldest rows are offered anyway and the wardens fetch them on the
offer. Readiness is never trusted for safety: each warden checks its own set at the offer. A batch
of verified rows below `--batch-fill` (default `max_batch`) waits until its oldest row is
`--batch-linger-ms` (250 ms) old, and until `--batch-interval-ms` (2 s, 0 turns it off) passed since
the previous fresh batch formed, so moderate rates log fewer, larger batches and every ballot waits
at most that interval more for `logged`. A full batch, the close drain, the offered rows again, a
split's rest, re-admission offers, the refusal of rejected rows and the `--ready-wait-ms` offer do
not wait for the interval. With `--max-queued-per-voter` (2) rows queued, a voter's third cast
within one interval is refused `VoterQueueFull`. A row that more than ν − q members report failing with
`BadSignature` or `BatchRejected` is refused `CustodyRefused` without an offer; `InvalidState` and
`Unavailable` never refuse a row. Several envelopes of one voter may share a batch, in `seq` order.
Right before the offer the worker repeats the order-dependent checks of the old synchronous path
per row against the log and the quarantine as they are (only this worker changes them for its
election), and the marking transaction then removes the rows found logged or refused: a row
already logged leaves the queue, and a row whose nonce is used or quarantined, whose digest was
quarantined, whose voter has `max_rejected_per_voter` rejections, whose `cast_at` its voter's
logged or held packages or an earlier row of the batch outrank, or whose new voter is over the cap
leaves it with its ciphertexts and a refusal record (`ingest_refused`). A row whose ciphertexts in
`cts` or whose body are damaged is refused `CustodyRefused` the same way and logged at `error`;
one whose body the hub cannot read at that moment (an I/O error on its own check) stays queued. A refusal never
deletes the ciphertexts of a digest that the log or the quarantine holds. While a batch is in
custody the worker reads the next window; it re-reads the rows' state before the offer, so a refusal
or a terminal state in between wins. Neither window keeps an envelope in memory: each package is
read from its body, checked against its digest, added to the window's commitment sums and dropped,
so the worker holds per row its header fields and ciphertexts (about 5.6 KB at ν = 5, against
about 63 KB with the envelope). A batch that offers every row of its window commits with those
sums; one that lost or gained a package (a NACK, a hold, a refusal before the offer) sums its
packages again from their bodies at the commit, and a hold or a park reads the envelopes it needs
from the bodies too. A commit (`commit_batch`) takes its rows out of the queue in
its transaction, and the worker forms the next batch at once, without waiting for a tick; it does
the same after an offer whose rows all left the queue. A verified NACK moves its rows to the quarantine
in one transaction, all it lists or none (their envelopes are read before the writer takes it); a
row parked moves in the transaction that parks it (its ciphertexts stay, the quarantine owns them); a NACKed
row the quarantine has no room for is refused `QuarantineFull`. Re-admission of held packages
alternates with queue batches. While the held packages fill the bound of [Admission-time
complaints](#721-admission-time-complaints) no queue batch is formed, and a queued ballot's status
says so (`blocked: HeldCaps`).

A timeout, a quorum out of reach, a failed ack round or a failed commit leaves the rows `offered`:
the election backs off 1 s, doubling to 30 s, and the backoff resets on a commit. A warden
that refuses the whole offer answers it with an `Error`; the offer ends as soon as the refusals
leave q acks out of reach. Only an offer that more than ν − q members refused for its envelopes
(`BatchRejected`, `BadRequest` or a NACK) counts towards isolating an envelope: silent wardens,
wardens that answer another error and failures of the hub only back off, and never cost a ballot.
After three refused offers of one batch only its first half is offered, the second going back to
`queued` and offered next, before any fresh window, down to one envelope; one envelope refused
three times alone is refused `CustodyRefused` and logged at `error` with the wardens' last
refusal. Each new composition backs off from 1 s again. So, whatever the backlog, an envelope the
committee refuses keeps the others out for at most `3 × (ceil(log2 max_batch) + 1)` failed offers
(33 at 1,024), each composition backing off from 1 s.

`BodiesMissing` (a member could not fetch the bodies it names within `OFFER_FETCH_WAIT`) is a
delivery fault. The answer counts as an answer, not as silence: after the quorum the hub does not
wait `nack_grace` for its member, and once such answers leave q acks out of reach the offer ends,
backs off and offers the same rows again in the same order, so members that acked re-send their
stored ack. It never counts towards isolating an envelope, never halves a batch and never refuses
one, but for the hub's own check: when more than ν − q members name one body (`BodiesMissing`, or
`Unavailable` in their report) in three offers in a row, the hub hashes its copy. A copy missing,
short or not hashing to `body_hash` is the hub's fault: it counts `body_corrupt_total`, logs at
`error`, refuses that row `CustodyRefused` and offers the rest of the batch next; an intact copy
refuses nothing.

**Close.** The election stops taking ballots at the first of: the organizer's close accepted, `now
>= end`. From then the enqueue transaction refuses every request (`NotOpen`), and the trigger
`ingest_queue_open_only` refuses a row once an organizer close is stored. Rows queued before that
moment are still offered, in `seq` order, for at most `--close-drain-secs` (45 s, at most 50 s, 10 s
under the wardens' close skew of 60 s after `end`) after it; the close runs once the queue is empty
or the drain is over, and after any batch in custody. The transaction that ends the drain deletes
every remaining row with its ciphertexts and records each as `ElectionClosed`; the close
transaction refuses to run on a queue that is not empty. The election then waits for its
held packages as before.

**Status.** `GET /v1/elections/{id}/packages/{digest}` answers, in this order: `Logged`, then
`Quarantined` or `Rejected`, then `Queued { seq, ahead, since_ms, retry_after_ms, blocked }`, then
`Refused { error, at_ms }`, else `Unknown` (for a terminal election whose records were purged,
`Unknown` means "not logged, hence not counted": refusal and quarantine records are not kept,
[Retention](#137-retention)), all read in one snapshot, so a ballot that moves from
the queue to the log or the quarantine meanwhile is never `Unknown`. `ahead = seq - queue_head` is an upper bound (rows
refused in between are counted) read from two rows, so no status query scans the queue;
`retry_after_ms` is the last custody round, taken between 250 ms and 1 s (1 s while `blocked`), per
`batch_fill` rows ahead and its own, plus what is left of `--batch-interval-ms` while its batch is not on offer and the queue
holds fewer than `batch_fill` rows, 250 ms to 10 s: short while its batch is in custody, longer only with the queue ahead; `blocked` is `Committee` while fewer
than q members are connected and `HeldCaps` as above. Only the worker writes `ingest_refused`, and
only for rows that were queued.

`GET /v1/elections/{id}/batches/{n}/digests` answers `BatchDigestsResponse { entry, digests,
body_hashes }`: a log entry with its certificate, the package digests in position order, about
32 bytes a package, and the body hash of each package, served with `Cache-Control: public, max-age=31536000, immutable` and outside the heavy-read
seats. A client certifies a logged ballot with it (`wardens_sdk::flow::check_logged`): the
certificate's fields equal the entry's, `log_head` follows from `prev_head`, `batch_no` and `D_b`,
`CustodyCertificate::verify_with_digests` holds against the local trusted list (`K` and `D_b` from
the digests, then q acks), and the ballot's digest is in the list. A 512-package batch costs about
16 KiB of digests plus the certificate (7,856 bytes per ack; about 56 KiB at ν = 5) to certify
instead of its packages. The Rust SDK's `Sequencer::wait_logged` and
`wait_logged` poll each status after `retry_after_ms`, taken between 250 ms and 10 s (without a hint
from 250 ms, doubling to 10 s), until it leaves the queue, and certify every logged ballot this way
(`Fate`); while the ballot furthest back is queued they ask about it alone, so a request of many
ballots costs one status read per poll. A package refused
`DuplicatePackage` is one the hub held before, so its status is followed too. The caller's timeout
ends only a queue that does not move: a poll that finds a ballot's `ahead` lower than the last one
keeps the wait going 4 × `retry_after_ms` past it, the hint taken between 1 s and 10 s.

`GET /v1/elections/{id}/queue` answers `QueueStatus` in counts only: rows `queued` and `offered`,
`queued_bytes`, `oldest_age_ms`, the batch `in_custody`, packages logged in the last minute, the
failed offers of the batch being offered, the wardens' last refusal of an offer, and `blocked`.

**Limits.** An election queues at most `--max-queued-ballots` (1,000,000) envelopes and
`--max-queued-bytes` (64 GiB of `bytes`; the ciphertexts add ν × 1,088 bytes per envelope); all
elections together at most `--max-queue-bytes-total`, by default 80 % of the free bytes of the
data directory's filesystem plus the bytes queued, read every 5 s. If the free space cannot be
read, the hub-wide cap is `--max-queue-bytes-total` if set, else there is none, logged at `error`.
The hub-wide cap counts `bytes`, the public form only: the ciphertexts and the log's copy of each
ballot take more on disk, and the 2 GiB floor is the disk guard: below it every submission is
`Busy`, logged at `error` when it starts and at `info` when it ends. Over any of these a request is `Busy` and stores nothing. The body
files live in the data directory, so the floor counts them. A body holds at most what one
request carries (`MAX_BODY_BYTES`, 64 MiB): the enqueue transaction refuses a larger envelope as
`Malformed` and stores nothing (no honest envelope comes near: the largest proof is 1.82 MB).

**Rollback.** `wardens-hub --data-dir <dir> --downgrade-schema 23` takes a version 24 file back to 23.
It is refused while a live election created at 24, or one whose key row is lost, holds a ciphertext,
which 23 could not read; it
first deletes the unreadable rows of terminal elections, 8,192 a transaction (resumable). The upgrade
to hub schema 23 (refused, the file unchanged, while an election is
not terminal) gives every body its address in the transaction that reads the version, then moves
the bytes of every body still in hub.db (`ballot_body_parts`) and of every package logged inline
before schema 20 (with its `log_voters` and `log_proofs` rows) to its file, 64 MiB a
transaction, each file fsynced before the transaction that drops its bytes; a move cut short
resumes at the next start, its progress on `/v1/health`, and `--check-upgrade` reports the bytes
to move and the free space needed (the 2 GiB floor, one chunk and the bytes). It re-encodes the
stored freezes and their acks with no `proofs_root`, and the elections it finds keep their proofs
(`proof_purge = 0`, [Retention](#137-retention)). Schemas 23 (hub) and 18 (warden) go back only
before an election is created at
23: `wardens-hub --data-dir <dir> --downgrade-schema 22` is refused while the upgrade to 23 has
not finished its move into files or while any election was created at 23 (its proofs may be
purged; roll forward instead); otherwise it copies every body file back into parts, 64 MiB a
transaction (resumable), and its last transaction re-encodes the stored freezes and their acks to
protocol 13 (no `proofs_root`) and drops what schema 23 added; the body directory goes last.
`warden downgrade-schema 17` is refused while an election is live, and drops each package's
`body_hash` and the verified set's columns. Schema 22 does not go back: `--downgrade-schema 21`
(hub) and `warden downgrade-schema 16` are not provided and refuse with that message, since every
election of a 22 file is verified-only and no earlier build serves it; wipe the data directory to
run one.
`wardens-hub --data-dir <dir> --downgrade-schema 20` takes a version 21 file back to
20 while it holds no group object ([Election groups](#54-election-groups)); `--downgrade-schema
19` then takes a version 20 file back to 19 once no election that is not terminal holds a queued, held or logged ballot: every body goes
back inline, 64 MiB a transaction (resumable), and the last transaction drops what schema 20
added and recreates the old queue. While a live election holds a ballot it is refused: roll
forward instead. `--downgrade-schema 18` then takes a version 19 file back to 18
([Retention](#137-retention)); then `--downgrade-schema 17` refuses while any row is queued,
drops what schema 18 added and sets version 17, for a hub of protocol 10 with wardens of
protocol 10 ([Signals, timeouts and versions](#132-signals-timeouts-and-versions)).

## 7. Verified mode

### 7.1 Admission rules

Every election needs a ballot validity proof on every ballot, checked by a `BallotValidator`. The
signed params must carry `FLAG_VERIFIED` (`ElectionParams::validate` refuses them otherwise; the bit
stays in the params digest, so the hub cannot drop it). The
[ballot STARK](#8-ballot-stark) implements the trait (`wardens_circuit::validator::StarkValidator`),
and the `wardens-hub` and `warden` binaries always inject it. The hub and the node take the
validator, the complaint verifier and (warden) the complaint prover as required values; there is
no default that checks nothing. Sections 2 to 6 describe the steps a ballot goes through; the
proofs are added here.

- The hub registers the election's ballot policy before it creates anything
  ([Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)). It
  rejects a ballot without a proof, or with one over 4 MiB (`MAX_PROOF_BYTES`), as
  `InvalidProof`, and keeps every admitted proof next to its package.
- Every proof travels in its ballot's body: the bytes `postcard(envelope, public form, no proof)
  || proof`, addressed by `body_hash = H("body", bytes)` and fixed by the hub at enqueue. No body
  holds a ciphertext. A reader checks the length and `body_hash` of what it received before it
  decodes anything (`wardens_protocol::body::open_body`). The custody offer names each package's
  body (`body_hashes`) and catch-up batches (`GET /batches/{n}`) list them; the envelopes there
  carry no proof. Before a warden acks, it checks, from the body the offer names, that every
  package is eligible (see
  [Eligibility](#51-census-and-csp-modes)) with a `pkgDigest` and a `(voter_id, nonce)`
  unique in the batch, and that every proof verifies with the voter's weight. Otherwise it
  stores nothing and answers the offer with `BatchRejected` and the reason instead of an ack.
  Catch-up applies the same checks before it stores a batch. A warden keys an election only after it fetched and checked the policy for it, and then
  registers it with its validator.
- In every election a warden also refuses, on custody and on catch-up, a batch holding a package
  digest or a `(voter_id, nonce)` that repeats inside it or is already in its stored log, pending
  or committed, before it opens any package. Otherwise a hub could replay a voter's earlier
  package, with its valid proof, after a re-vote. The hub refuses the same at admission by a
  lookup, before any signature or proof check: a digest already logged or ever quarantined
  (`DuplicatePackage`), or a `(voter_id, nonce)` logged or quarantined under another digest
  (`ReusedNonce`). `verify_verified_election` rejects a log with a repeat.
- Bad ciphertexts are resolved at admission, during voting (see [Verified tally](#72-verified-tally)):
  a warden that cannot open a package NACKs it at custody, the hub holds it in quarantine and logs
  the rest of the batch at once, and a valid complaint, a zero-knowledge proof by that warden that
  its package is bad (its seed does not open the commitment, or its ciphertext is malformed),
  rejects it for good. An honest package has no valid complaint, so no warden, and no group of
  wardens, can reject or exclude it; a voter who sends bad ciphertexts only gets its own ballot
  rejected.
- Batches are capped by count and by bytes; see [Limits](#155-limits). `MAX_BATCH_BYTES` (60 MiB)
  counts the envelopes without their proofs (`batch_public_bytes`), at the hub's batch check, the
  offer and the batch responses, so 1,024 envelopes fit at ν = 5 in either eligibility mode. A
  `POST /batches` is bounded by `MAX_BODY_BYTES` alone: `Sequencer::enqueue_batches` cuts requests
  at it, counting whole bodies (`batch_bytes`).
- A freeze binds `proofs_root`, the root of a Merkle tree with the counted tree's shape and leaf
  order whose leaf for each counted package is `H("proofs-leaf", pkg_digest || body_hash)` (inner
  nodes `proofs-node`, `wardens_protocol::proofs`); its acks are signed under `freeze-ack-proofs`
  (`freeze-ack-sums` body, then the root, 197 bytes). A freeze made before protocol 14 has no root
  and verifies under `freeze-ack-sums`; no warden signs one again.

### 7.2 Verified tally

An election proves its exclusions and checks every published sum. No partial sum is
released before a quorum of wardens has agreed on what is counted, nothing is excluded without a
complaint proof, and no sum is used unless it opens the commitment sum of the counted set. A prover
and a verifier implement the `ComplaintProver` and `ComplaintVerifier` traits of
`wardens_protocol::complaint`; `wardens_complaint::wardens` implements both with the [complaint
proof](#10-proven-complaints). The hub and the warden take a `ComplaintVerifier` as a required value, and the warden a
`ComplaintProver`.

#### 7.2.1 Admission-time complaints

Before it acks a batch, each warden opens every package (in
parallel): it checks its own ciphertext against the package's `cd_i` (a mismatch is the hub's
fault, answered with an error, never a NACK; [Custody](#25-custody)), then derives its seed and
randomness and checks the package's `t0_i`. If some do not open
it acks nothing and answers with a signed `CustodyNack` listing them. The hub moves each NACKed
package to a quarantine (persisted, per election), in the transaction that takes it out of the
ingest queue, or refuses it (`QuarantineFull`) when the quarantine is full, and offers the rest of
the batch again at once: an honest package costs one more offer round (about one more 120 ms
signature per warden plus the ballot proof checks at release speed), not a timeout. Each
package's status tells its submitter (`Logged`, `Quarantined`, `Refused { QuarantineFull }`,
[Ingest queue](#65-ingest-queue)). A NACK that holds nothing (its
warden at `max_held_per_warden`, ignored, or already counted for this batch) leaves its package in,
since q others may still ack; only once the offer can no longer reach q are such packages taken out,
held and offered alone after the rest commits, never refused. An offer ends at once, with
`InsufficientCustody`, when the members that acked plus the connected ones that have not NACKed it
are fewer than q, instead of waiting `ack_timeout`. A member away for less than `reconnect_grace`
(30 s) still counts, since a reconnect gets the offer again; such an offer ends at `reconnect_grace`
or `ack_timeout`, whichever comes first. After q acks the hub waits until every connected warden
whose NACK still counts has answered, or `nack_grace` (10 s) has passed, so a warden still checking
ballot proofs on a large batch is not missed. These timers (`ack_timeout`, `nack_grace`,
`late_after`) act only once the hub has handled, in arrival order, every answer and other command
the election had received when the timer ran out: a hub held up by its own writes, such as a
complaint store, neither fails an offer whose q acks are in nor commits past a NACK that came in
time. Answers received after that do not hold the timer off. A connected warden that leaves `silent_batches` (3)
first offers in a row unanswered by their commit is flagged silent and not waited for. One that
answers `silent_batches` first offers in a row more than `late_after` past their quorum is marked
late, where `late_after` is twice the time from the offer to its quorum, at least 2 s and at most
`nack_grace`. A late-marked warden is waited for only `late_after` past the quorum, until it answers
a first offer within that again, which clears the mark. The mark only shortens that wait: it never
mutes the warden on re-admission offers, and a first offer it has not answered at the commit
counts as silence only if no signed answer to it arrives within `nack_grace` of its quorum. So a
warden that answers every batch just inside `nack_grace` costs each batch at most `late_after`
instead of `nack_grace`, and a Byzantine one that answers just inside `late_after` still costs up to
about twice the round. A signed
answer to a recent offer clears the silent flag: to a first offer within `nack_grace` of its quorum (before
or after its commit), or to a re-admission offer within `nack_grace` of its end, committed or not,
so a warden that recovers after the close request, when no first offer comes any more, is waited for
again at the next re-admission. Re-admission offers have no grace and count no silence. One silent
warden costs at most 3 × 10 s per silent spell, where waiting on every batch would cap admission at
one batch per 10 s. A re-admission offer also stops counting a flagged member as a possible
ack, so it ends as soon as q is out of reach, and an offer alone lasts at most `nack_grace` (10 s),
which also covers a warden that acks first offers but ignores re-admission ones; with the 1:1 share,
honest admission then keeps at least one batch per 10 s while such offers are queued. Whether q is
still reachable is checked when a NACK or a tick arrives, never before the first answers to an offer
are read. The NACKing warden proves the complaint in the background and uploads it, signed with its
SLH-DSA key under the tag `complaint-upload` over `election_id || i || pkgDigest ||
H("complaint-proof", blob)`; its proving progress before a Ready is signed too (`ready-progress`).
Each upload thus costs the warden one SLH-DSA signature and adds 7,856 bytes. The hub checks the
upload signature before any lookup: an unsigned or badly signed upload gets `BadSignature` and has
no effect. It then turns down an upload of a refused warden, checks one upload per
`(election, index, pkgDigest)` at a time (a concurrent duplicate gets `Busy`), and checks the proof
once, off the election worker on a hub-wide pool. Only a signed upload whose proof the verifier
finds invalid refuses its warden; a failure on the hub's side (its stored package, its matrix, the
verifier's own error) answers `Internal` and refuses nobody. A valid complaint rejects the package
for good (the hub keeps that one complaint and its package, drops the ballot proof, and tells the
committee with `QuarantineResolved`, so the others stop proving it), and the hub stores it and its
effects in one transaction. A later valid proof for the same package replaces a stored one that no
Ready signed, until that warden's Ready is frozen. A complaint that rejects a package while
it is in a re-admission offer takes it out of that offer before any commit, so a package is never
both rejected and logged; one arriving after the commit makes it an exclusion at the freeze.

A held package without a valid complaint after `quarantine_timeout` (2 min) is offered again. It
stays held until the transaction that logs it. A re-admission may come after `end + 60 s`
(`end + CLOSE_SKEW`), when a warden acks no body it verifies later: it acks a package then only if
its verified set ([Custody](#25-custody)) holds the offered body with a `verified_at` no later than
that instant, whenever the offer is read. A voter keeps at most K = 4 rows in the set
(`VALIDATED_PER_VOTER`): verifying one more evicts the voter's least recently verified. A committed
package takes its voter's rows cast no later out of the set, itself included; so does the hub's
`QuarantineResolved` for the packages it names, and destruction empties the set. An abandoned offer
(timeout, no quorum, a hub restart) or a lost `QuarantineResolved` so leaves at most K rows per
voter, and no `Busy` follows from it. Residual: a held ballot loses its late re-admission only after
K later verifications of its voter's newer packages that never commit (the voter's own failed
revotes); the voter repairs it by voting again before the deadline. The set's per-election bound
(`2 × ANNOUNCE_WINDOW` rows outside a pending batch) limits only pre-verifications from
announcements; a body fetched for an offer is always recorded. A ballot NACKed shortly before `end`
is so still re-admitted, also across a warden restart, while a package whose body a warden first
verifies after the deadline is refused by that warden. A warden that was offline at the first offer
and never verified the body in time does not ack its late re-admission, so it needs q wardens that
verified it in time. Re-admission never holds up the batch queue: the
worker makes one re-admission offer per step, a window cut by count (`max_batch`) and bytes (`MAX_BATCH_BYTES` of envelopes without their proofs)
or one package alone, the two queues in turn, and serves a queued batch between two offers, so an
honest batch waits at most one re-admission offer whatever the number of held packages. Each tick
adds the packages newly due to the queues, so packages offered alone never starve the windows of
honest held packages. Its NACKing wardens ack nothing and q others must; a package NACKed again is
offered alone from then on. A package not logged backs off: its next offer comes
`quarantine_timeout` later, doubling up to 16 times that (2, 4, 8, 16, then every 32 min). The close
waits until no package is held (it answers `Ready`, keeps the request across a hub restart, and runs
from a later tick), for at most `tally_deadline` from the close request or the scheduled end,
whichever is earlier, and never past `MAX_TALLY_DEADLINE` (24 h) after it, when the wardens
destroy their seeds (a hub refuses to start with a `tally_deadline` above it); then it runs and logs
those still held as an error. During that wait each
unresolved package is offered at most once per backoff step, ν × about 1.2 KB (its digest, body hash
and the member's ciphertext; each member fetches the body once) of hub egress each time (5,000
unresolved packages at ν = 5: about 29 MB per step, at 2, 6, 14, 30 min and then every 32 min). So a lying NACK delays an honest ballot
and keeps it out only if re-admission is still behind when the close runs at `tally_deadline` after
the close request. With the queues in turn, the windows get every other re-admission offer, up to
`max_batch` (1,024) held packages each, as envelopes without proofs fit `MAX_BATCH_BYTES` well
before: a liar's 1,000 held honest packages fit one window, so at most two re-admission offers
behind any number of unloggable packages offered alone (a minute or two at release speed, longer while an unflagged mute member
makes alone offers last `ack_timeout`).

Abuse is bounded per voter and per warden. A held package is dropped by a package of the same
voter cast no earlier (its `cast_at` at least the held one's), whether that one is held or logged,
and the committee is told; a package cast earlier is refused (`CastAtBehind`), so a voter has at
most one held package ([Ballot order](#64-ballot-order)).
A digest ever quarantined is a duplicate when sent again, so resending a bad package costs no offer.
A voter with `max_rejected_per_voter` (3) rejected packages has its packages refused
(`TooManyRejected`; no honest package is ever rejected). Each rejection keeps the package (about 57
KB at ν = 5 and 16 fields) and one complaint proof, so at most 3 of each per voter. A voter that
replaces its held package before the proof lands is not counted (each replacement costs one NACK
round and no disk: the dropped row keeps only its digest). An election holds at most
`max_quarantine` (10,000) packages through NACKs; parked packages (taken out only when q was out of
reach) are outside that cap and every other, about 0.7 MB each with the ballot proof, and still one
per voter. What the quarantine retains is bounded before any new batch is offered: once an election
holds `max_quarantine + max_parked` (11,000) packages or `max_held_bytes` (4 GiB) of them, no
batch is formed from the ingest queue until re-admission drains them (`blocked: HeldCaps`); a batch
adds at most `max_batch` packages past the bound. One warden's NACKs hold at most `max_held_per_warden`
(1,000) packages not yet offered again. Only one NACK per warden acts on a batch, across its offers.
Each package re-admitted and logged with other wardens' acks and no valid complaint gives its
NACKing wardens a strike, and a valid complaint of that warden arriving later (the package is then
excluded at the freeze) reverses it. A warden with `max_unproven_nacks` (8) unreversed strikes has
its NACKs ignored until its proofs bring it below that, so an honest warden only behind on proving
during a flood gets its NACKs back; one whose signed Ready or signed complaint failed its check
has them ignored for good (both persisted). `GET /packages/{digest}` tells a submitter what became of a package
(queued, logged, quarantined with the NACKing indices, rejected with the warden and its proof,
checkable with `verify_rejection`, or refused out of the queue). The SDKs follow it to learn
what became of each submitted ballot ([Ingest queue](#65-ingest-queue)).

#### 7.2.2 Complaint proving

The warden proves complaints in the background and stores each proof and its
digest in its database, so proofs survive a restart. Its complaint proofs, of every election it
serves, share one proving budget of `proving_slots` slots (default: one per core while each gets 1.25
GiB, `COMPLAINT_PROOF_MEMORY`, of the memory left: the lesser of `MemAvailable` and the cgroup's
limit less its usage, minus 2 GiB of headroom; at most 4 where neither can be read; see "Sizing"
under [Limits](#155-limits)). Each proof takes one slot, granted in arrival order; the prover makes
only `0xC6` proofs, about 1.15 GB each. A committed package that does not open (only
possible for a warden that missed its admission and caught up later) is proved the same way. The
prover gets the params, the warden index, the warden's `KemSeed`, its signed encapsulation key `ek`
from the key set, and the package's `ct_i` and `ctx`. It returns a claim and a zero-knowledge proof,
and the complaint on the wire is one blob that carries the ciphertext it is about:
`0x03 || ct_i (1,088) || seed (32) || proof` for a *seed claim* or `0x04 || ct_i || proof` for a
*malformed claim*. The tags `0x01` and `0x02` of the blob without its ciphertext are refused and
never reused; the complaint STARK's own claim bytes (`0x01`, `0x02`, inside its statement digest)
are a separate encoding and unchanged. Decoding is strict: a whole ciphertext, a whole seed for
`0x03`, and a non-empty proof of at most 4 MiB. A seed claim proves that `seed_i` is the seed derived from
decapsulating `ct_i` under the key generated from `KemSeed`. A malformed claim proves that decapsulating
`ct_i` under that key fails the re-encryption check, so the key it yields is the implicit-rejection one. The `Ready` and the upload sign `H("complaint-proof", blob)`, which covers the ciphertext, and
`MAX_COMPLAINT_PROOF_BYTES` (4,195,425 bytes: the tag, the ciphertext, the seed and a 4 MiB proof)
caps the blob. A prover error or panic on one package is logged and
retried with a backoff from `complaint_retry` (5 s) doubling up to 5 minutes; the other packages go
on. A complaint whose voter has a later committed package is skipped. Every proved complaint is
uploaded as soon as it exists, during voting too, a window of 8 at a time, each awaiting the hub's
answer. The warden has no access to a seed once the election's seed is destroyed or past
`end + MAX_TALLY_DEADLINE`; a complaint proof already running may finish, and the prover reads the
seed only once it holds a proving slot. The injected prover MUST pass differential tests against
`ml-kem`: a ciphertext on which
circuit and `ml-kem` disagree would make one voter's package unprovable.

Every checker applies the same rules (`verify_complaint`). It accepts a complaint about warden `i`
of package P only if `H("kem-ct", ct) = cd_i` of P's public form, for the blob's `ct`; that check
runs before the proof check, and a mismatch is `ComplaintError::Invalid`, refused like any invalid
signed complaint. The unchanged complaint STARK then runs with that `ct`. A seed claim excludes a
package only after a public check: the checker expands `r` from the claimed seed and the claim is refused if
`A · r` equals the package's `t0_i` (`ComplaintError::Opens`), because then the commitment is fine.
A malformed claim excludes the package on its proof alone, independently of any seed. A warden
never proves or uploads a complaint about a package its own seed opens: before proving, the
`prove_complaint` wrapper decapsulates, derives its seed and refuses (`Opens`) if that seed opens
`t0_i`, whatever the claim would be; after proving it checks that a seed claim carries its own
seed. A skipped complaint leaves the package unopened for that warden, which then does not ack and
abstains. A seed claim publishes that warden's randomness and attempted share for that one ballot
(see [Security contract](#151-security-contract)).

#### 7.2.3 Ready messages

At the close each warden lists the final packages it cannot open (`L_i`). If
every complaint is already proved it signs its `Ready` at once: `(election, manifest_head,
batch_count, L_i)`, with `L_i` the sorted list of `(pkgDigest, H("complaint-proof", blob))`, 64
bytes per package. Otherwise it answers with a `Progress` (how many complaints remain) and repeats
it every `progress_interval` (10 s) until the Ready can be signed. The Ready travels alone; each
complaint proof is its own signed `Complaint` message, usually uploaded during voting already,
and the warden asks `GET /readys/{index}/status` which ones the hub still lacks. The hub checks a
Ready before it loads anything: the signer is that committee member, an identical re-send is answered at once,
another Ready of the same warden is refused, then the election id and the signature, and only
then the manifest, the sorted distinct list and that every listed package is a final package of
the log (`Ready::check`: `Unauthenticated` or `SignedInvalid`). It checks each complaint once, against the signer's
`ek` and the logged package, and stores it by `(index, pkgDigest)`. A Ready counts once every
listed complaint is stored with the signed digest. A warden whose signed Ready or signed
complaint upload fails its check, for example one that lists an honest package or a package that
is not final, is refused for the rest of the election; a Ready that does not verify under its
warden's key for this election (a forgery in its plaintext session, or its Ready of another
election) refuses nobody, whatever else is wrong with it. Ready
messages and proofs are served by `GET /readys/{index}` and
`GET /complaints/{index}/{digest}`.

#### 7.2.4 Freeze certificate

The freeze quorum is r = ⌊(ν + θ − 1) / 2⌋ + 1 (ν = 3, θ = 2: 3;
ν = 4, θ = 2: 3; ν = 5, θ = 3: 4; ν = 7, θ = 3: 5; ν = 7, θ = 4: 6). The hub freezes at once when
every committee member's Ready counts. After `report_timeout` it freezes with at least r once
every missing member is refused, silent (no Ready or complaint for `report_timeout` and no
progress whose `remaining` went down within `progress_stall`, 60 s), or disconnected for longer
than `reconnect_grace` (30 s) since its last message; a member whose count keeps going down is
waited for. A progress signs `election_id || i || manifest_head || remaining || issued_at` (unix
ms): the hub takes one only if it is newer than the last one taken from that warden and no older
than `progress_stall` plus `CLOCK_SKEW`, nor more than `CLOCK_SKEW` ahead, and only then counts it
as a sign of life. So a captured progress replayed in the same session is refused, and one replayed
after a hub restart (which forgets the last one) counts at most once, within that window. A Ready
is a sign of life only when the hub stores it as that member's first, after its signature checks:
a refused Ready, or a repeat of the stored one, does not reset the member's silence. At `ready_deadline` (30 min after the close) it freezes with at least r whatever the
progress. The freeze holds every Ready
that counts. It sends every warden a `FreezeRequest`: the final
manifest, those Ready messages, the exclusion set X = the union of their lists, the counted-set
digest and the sums digest. The counted-set digest is `H("counted-root", election_id || count ||
root)` (count as u64), where `root` is the Merkle root over the counted package digests sorted
ascending: an inner node is `H("counted-node", left || right)`, a level pairs its nodes left to
right and carries an odd last node up unchanged, and the root of an empty set is 32 zero bytes
(`wardens_protocol::counted`). The sums digest is `H("commitment-sums", election_id ||
CommitmentSums::encode())`, the encoding being `count (u64) || t0_1 || t1_1 || ... || t0_ν ||
t1_ν` in canonical u64 words: the commitment sums of every warden's slot over the counted set.
The hub builds the counted set, its tree and its sums once, stores them with the freeze and only
then sends the request; a store that fails is tried again at every tick, and the request is sent
once it succeeds, also after a hub restart. A warden asked again for the freeze it acked answers
with its stored ack, without reading its log. Each warden checks, before it fetches anything, that the manifest matches
its own log and that the Ready indices are distinct committee positions, at least r and at most ν;
then that each Ready is signed and lists final packages only, that X is exactly their union, that the counted set it computes from its own log gives
the same digest, and that the commitment sums it adds up from its own copies of the counted
packages give the same sums digest; then, for each excluded package it did not list itself, it fetches one listed
complaint, checks it with its own `ComplaintVerifier` and drops it, trying the next listing if
one fails, four packages at a time (the keys come from the verified key set). One valid complaint
is what an exclusion needs; the hub checked every complaint and refused any warden with a bad
one. The
counted set is each voter's final package, then minus X; an earlier package is never counted
instead. The warden then stores and signs one `FreezeAck` under the tag `freeze-ack-proofs`, over
`election_id || i || batch_count || manifest_head || exclusion_digest || counted_set_digest ||
sums_digest || proofs_root` ([Admission rules](#71-admission-rules)), but only if it can open every counted package, so every signer can sum. A different freeze later gets `ConflictingTallyInput` and the
warden publishes nothing more for that election; a valid quorum certificate over another freeze
halts the election at that warden, and the halt is stored. The hub collects r acks into a
`FreezeCertificate` and sends it on; at every partial it checks that the counted set and the sums
it rebuilt (after a restart, from the log) are the certified ones. A warden publishes its partial sum or abstain only after it
has checked r distinct valid signatures over one freeze: the freeze it acked, or, if it acked
none, the hub's freeze request, which it then checks in full and binds. So a warden that was
down, or that cannot open a counted package, still publishes under the certificate. Two
certificates over different freezes would share 2r − ν > θ − 1 signers, so at least one honest
warden would have acked both, which it never does. A hub that shows different freezes to
different wardens gets no certificate, nobody publishes, and the election ends
`Failed(TallyTimeout)`. A certified counted set that is empty needs no sum: the hub finishes with
a zero tally and no partial. `GET /freeze` serves the freeze with the indices of its Ready
messages; clients fetch each Ready on its own. Since every ack covers the sums digest, a
certificate is r agreeing signatures over the counted set and its commitment sums, which is what
the [light receipt check](#light-receipt-check) uses.

#### 7.2.5 Publishing aggregate openings

A warden publishes its partial only under a freeze certificate ([Freeze certificate](#724-freeze-certificate)).
It then re-opens the counted set: for each counted package it decapsulates again, derives the seed
and the randomness, checks the commitment and adds the opening to its sums. It stores no per-package
secret between the custody check and the tally, and it destroys its seed with the election.
`PartialResult` is its signed message: the sums `S_i`, the randomness `R_i` and the counted-set
digest, signed under the tag `partial-aggregate`; the signed body covers `S_i`,
`H("aggregate-randomness", R_i)` and the digest, and one body is published per election. The hub
computes the commitment sums of its own counted set, once per election, and checks each partial in
this order: the signature, the stored manifest head and exclusion digest, its own counted-set digest
against the certified one, then the opening with its own count ([aggregate check](#61-aggregate-check)). A partial that fails is recorded in
`rejected_partials` with its reason and counts as absent. An aggregate that opens the commitment
sum needs no other to give the tally, but the hub waits after the θ-th valid aggregate for the other
connected wardens' (`partial_grace`), so the cross-check behind `Inconsistent` runs: the result is
`Consistent` with more than θ, `NoCrossCheck` with exactly θ. Every θ valid aggregates give the
same tally. A certified counted set that is empty needs no aggregate. An abstain carries no aggregate,
and it is not a zero share.

#### 7.2.6 Verification

`verify_verified_election` (or `verify_verified_election_data` on fetched data)
takes a `ComplaintVerifier`. The online check runs in two passes and downloads nothing from a
batch before the first pass is done: the key set and the organizer's signature, the log chain,
every custody certificate, the freeze request with its Ready indices (distinct, at most ν), its
certificate, every Ready list and every partial and abstain signature. Complaint proofs are fetched
only after the Ready lists pass. The second pass streams the batches newest first, each from its
last position, checks each against its log entry and `D_b` before it keeps anything, and keeps
about 150 bytes per ballot plus up to 4 batches in flight (about 256 MiB at most) and up to
64 MiB of excluded packages (16 MiB in WASM), kept for their complaints. It adds a
package to the commitment sums when it outranks every package of its voter met so far
([Ballot order](#64-ballot-order)) and is not excluded; an excluded one still marks its voter. An
honest hub logs each voter's packages in rank order, so what it adds is the counted set. After the
counted set is known, the batches that hold an added package outside it (a log out of rank order)
are read again to subtract it, and those that hold an excluded package past the 64 MiB to check
its complaints; the added packages must then be the counted set, compared by log index. A
complaint that cannot be fetched is a fetch error, not a verification failure. A complaint the hub
does not serve (404, undecodable, too large) or serves with bytes that do not hash to the signed
`proof_digest` is bad serving, evidence against no signer: an excluded package that no listing
proves and one of whose listings is served so is `ComplaintMissing` (`incomplete`,
`complaint_missing`), reported only once every other check passed; it is refuted only when every
listing serves its signed blob and each fails its check. It downloads every logged package and
recomputes each package digest, each `D_b` and the counted set and its digest. It checks the freeze
request as a warden does (at least r valid Ready messages, X their union) and the quorum certificate
over that freeze, and one valid complaint for every excluded package, which is what "excluded by a
valid complaint" needs (the rule that every complaint of a Ready is valid stays a warden rule).
`verify_verified_election` fetches that one proof per excluded package, checks it with its own
`ComplaintVerifier` and drops it, eight at a time in parallel, so no proof set is held.
`fetch_verified_election_data` instead returns every listed proof with the data, and the
verification checks them; fetched data carries no "already checked" mark. The verification rejects a
log in which a package digest or `(voter_id, nonce)` repeats, allows one partial or abstain per
index, checks the signature of every published partial and its aggregate opening against the
commitment sums it builds itself from the counted set, with its own count (every election, not only
verified ones), requires the certificate's sums digest to be the digest of those sums
(`Tally(SumsMismatch)` otherwise), and accepts a zero tally without partials only for an empty
certified counted set.
A log without a freeze request fails with `MissingFreezeRequest`.

Eligibility is always checked: every logged package must name a census voter, or carry a
credential of the election's CSP key, and carry that voter's key and signature, from
`GET /batches/{n}` alone, which serves the envelopes without their proofs and the address
(`body_hash`) of each one's body (and, in census mode, the census checked against the params).
Ballot validity is checked from the bodies of the counted set only: the hub deletes the other
proofs at the terminal step, and the report says "proofs checked for the counted set only". After
the batches, the complaints and the sums, the verification reads each counted package's body from
`GET /bodies/{body_hash}` by the address its batch lists, up to 8 at a time (4 in WASM), the
hub's default public seats, and checks the bodies already read, in parallel, while the next ones
are read; errors are reported in log order. A body is the envelope its batch serves followed by
the proof, so during the batch pass the verifier reads, for each package it adds, only the proof
(`Range: bytes={n}-`, `n` the length of the envelope's encoding) and rebuilds the body from the
batch's envelope. A rebuilt body that does not hash to its address (the stored envelope carries
another valid signature, say) is read whole and judged as below, never refuted for that. One read
probes whether the server honours `Range` and the next batch waits for its answer; the other
bodies its batch adds, and every body from a server that sends the whole body (200), are read
whole after the counted set is known. Proofs read during
the pass come before the freeze checks, so an audit that fails there has read them already. Bytes over the
election's largest body, or that do not hash to that address, are refused before anything is
decoded, and a body must hold that package signed by an eligible voter (`BadBody`); its proof must
pass a `BallotValidator` built from the election's policy, with the voter's weight
(`BallotProof`). Then it recomputes `proofs_root` from the counted digests and the listed addresses
and compares it with the freeze certificate's. Only on a mismatch does it read
`GET /counted/{digest}` of each counted package: the first, in log order, whose `proofs_path`
proves another leaf under the frozen root while its listed body's proof verifies is
`Substituted` (the hub lists another body than the one the freeze quorum checked); a mismatch no
path explains is `Tally(ProofsRootMismatch)`. A counted body the hub does not serve (404 or 410)
is `BodyMissing`, naming the package: no verdict (`incomplete`, `body_missing`), reported only
once every other check passed, so a refutation comes first. A 503 is read again after its
`Retry-After` (at most 30 s each, 64 tries and 600 s of waiting) and in the end is a failed
fetch, never a missing body. `fetch_verified_election_data` with ballot proofs keeps each proof the
hub still serves, from a body that must hold the envelope its batch serves; offline, a counted
package held without its proof is `BodyMissing`, and `proofs_root` is recomputed from the held
bodies. An election frozen before protocol 14, whose certificate has no `proofs_root` and verifies
under `freeze-ack-sums`, takes the legacy path: its counted bodies are read by the listed
addresses and their proofs checked the same way, with no root to compare, and the report says the
bodies are not bound by the freeze (`bodiesBoundByFreeze: false`). A verifier that skips the proofs (a cost
choice, `--no-proofs` in the CLI, [Command-line verifier](#136-command-line-verifier-and-docker-test-network)) says
so in its report, and then ballot validity rests on the wardens' checks: every custody
certificate and the freeze certificate hold at least one honest warden that ran the validator, as
long as fewer than q wardens are dishonest. A terminal election migrated from before the policy
table has no stored policy, so its proofs cannot be checked: the audit gives `incomplete` unless
proofs are skipped.

#### 7.2.7 Voter check

`verify_ballot_counted(trusted, expected_params, receipt_digest, data, complaints, validator)`
answers "my ballot was counted" from data served by the hub or any mirror.
`expected_params` are the params the ballot was built under (committee, θ, flags and the rest must
be equal). It runs every check above, then finds the receipt's package in the log. That package is
in a batch whose `D_b` chains to the manifest head in the freeze certificate. It must also be the
final package of its voter ([Ballot order](#64-ballot-order)) and outside the exclusion set. The answer is a `CountedReceipt` with the
verified tally, or `NotFound`, `NotCounted(Superseded)` or `NotCounted(Excluded)`;
`NotCounted(Excluded)` means a warden proved the package unopenable with a valid complaint. A
custody certificate alone shows only that a batch was stored; the positive answer rests on the
freeze certificate. The data it needs comes from `GET /freeze`, `GET /complaints/{index}/{digest}`,
`GET /batches/{n}/packages` besides the usual routes. `verify_ballot_counted_online(client, id,
trusted, expected_params, receipt_digest, complaints, validator)` compares the served params with
`expected_params` right after it reads the election, then fetches the rest and checks each
complaint proof as it arrives, holding none; `fetch_verified_election_data` keeps every listed
proof, for offline archives. The receipt check still downloads every logged envelope (about
62 KB per ballot at ν = 5, more with the ballot proofs of an audit), since the counted set and
the commitment sums need every package; the log is read in pages ([Limits](#155-limits)), so its
size bounds no check (the [light receipt check](#light-receipt-check) below needs neither). The online
verifiers run their CPU-heavy steps under `block_in_place` on a multi-thread Tokio runtime; on a
current-thread runtime they block it.

##### Light receipt check

`verify_ballot_counted_light(client, id, trusted, expected_params, receipt_digest)` (or
`verify_ballot_counted_light_data` on a `LightEvidence` from `fetch_light_evidence`) answers the
same question from a few hundred kilobytes, whatever the number of ballots. It reads `GET
/elections/{id}`, the certificate from `GET /freeze`, `GET /sums` (the `CommitmentSums` encoding
of the frozen counted set), `GET /counted/{digest}` (the receipt's Merkle path, or the two
neighbouring leaves that show it absent) and `GET /result`, the last four together after the key set
and the params pin pass, their errors taken in that order (an unfrozen election is
`MissingFreezeCertificate` whatever else fails); no log, census or batch. It checks, in
order: the key set and the organizer's signature; that the authenticated params equal
`expected_params` (a difference is `ReceiptError::ReceiptParams`: the receipt is unsigned, so it
is not evidence against the hub) and are verified; the freeze certificate (r distinct trusted acks over one freeze); that the
served sums decode strictly and hash to the certified sums digest; every partial and abstain, one
per index, signed and bound to the certified manifest head and exclusion digest; that the
election is `Finished`; each partial's aggregate opening against its warden's certified sum with
the certified count; the published tally from the partials and its bound; and last the receipt's
path against the certified counted-set digest. The answer is a `LightReceipt` (position among the
sorted counted digests, counted-set size, tally, consistency), `NotCounted(NotInCountedSet)` when
the proof shows the receipt absent (the full check says whether it was not logged, superseded or
excluded), or `NoTally(state)`; a forged path is `Tally(BadCountedProof)`.

The light check trusts that fewer than r of the ν wardens are dishonest, so that at least one of
the r freeze signers is honest; it then rests on that warden for the counted set (eligibility,
ballot proofs, ballot order, the voter cap, no repeated package, a valid complaint behind every
exclusion) and for the commitment sums. Since r ≥ θ, the assumption holds whenever privacy holds
(fewer than θ dishonest wardens). With r or more dishonest wardens it can accept a wrong tally that
opens their certified sums; the full check refuses it, since it builds the sums itself and compares
them with the certified ones. Fewer than r dishonest wardens make the certified freeze valid, not
unique: with θ to r − 1 dishonest wardens a hub that shows different freezes to different honest
wardens can get two certificates (ν = 5, θ = 3, r = 4: three dishonest signers with one honest
signer each), and the light check accepts the one it is served. As for the full check, which checks
the log it is served, a unique freeze needs fewer than θ dishonest wardens or an honest hub
([Who is trusted for what](#152-who-is-trusted-for-what)). Beyond that the hub only serves the
evidence: everything it serves is signed by wardens or checked against signed digests. The full
check stays the reference.

### 7.3 What an election still trusts

- Liveness. The hub can stall. The freeze needs r Ready messages and then r acks before
  `tally_deadline`. Because the hub waits for every connected warden that still reports progress,
  every honest Ready is in the freeze unless it misses `ready_deadline`; then ν − r wardens may
  fail to ack (down, or withholding) and the certificate still forms:

  | ν | θ | r | Wardens that may withhold the freeze |
  |---|---|---|---|
  | 3 | 2 | 3 | 0 |
  | 4 | 2 | 3 | 1 |
  | 5 | 3 | 4 | 1 |
  | 7 | 3 | 5 | 2 |
  | 7 | 4 | 6 | 1 |
  | 9 | 5 | 7 | 2 |

  So θ − 1 colluding wardens can block every freeze (they cannot break privacy) unless
  ν ≥ 3(θ − 1) + 1 (θ = 2: ν ≥ 4; θ = 3: ν ≥ 7). 5/3 tolerates one withholding warden; where two
  faults must be tolerated use 7/3, with q ≤ 5 so two absent wardens cannot stop custody either.
  The hub logs a warning when an election is created below that.
  An honest warden that misses
  `ready_deadline` (still proving) cannot ack when one of its unopenable packages stays counted,
  and then counts against that margin; see "Sizing" under [Limits](#155-limits).
- A late option on a bad ballot. A voter that sends a bad ciphertext on purpose, together with
  the warden it targets (which can leave its complaint out) or with the hub (which decides which
  Ready messages arrive before the freeze), decides after the close whether its own package
  counts. Only that deliberately malformed ballot is affected, and nobody below θ knows the tally
  at that point.
- Eligibility. The organizer's signed census decides who may vote and with what weight; it is
  public and fixed at creation. In CSP mode the CSP key in the signed params decides instead, during
  the election: the CSP can issue credentials to voters who should not have them, and nothing is
  fixed before voting, though every used credential is public afterwards. Nobody but a voter can
  sign that voter's ballot.
- Ballot validity, unless the verifier passes a `BallotValidator` (see [Verification](#726-verification)).
- The proof systems. A false complaint censors one ballot, and the tally soundness argument starts
  from valid ballot proofs, so both rest on the injected proof systems: for the ballot STARK at
  least 104.88 proven bits under DKT26 and 101.37 under BCHKS25 (list-decoding, weakest round) and
  104.88 conjectured classical bits for one proof (100.18 under DKT26 for an earlier election's
  P16x4 proof, [STARK security](#11-stark-security)), for the
  complaint proof at least 105.05 proven bits under DKT26 and 100.20 under BCHKS25 and 107.06
  conjectured, which is not a 128-bit claim (see [Security
  contract](#151-security-contract)). The complaint witness is the warden's
  KEM seed, proved on statements a voter chooses, so the prover MUST be zero-knowledge per proof
  with hedged randomness.
- Seed choice and decryption failure. The complaint proof shows that the warden's key is ML-KEM
  KeyGen of its seed, so the decryption failure bound of an honest key, about 2^-164.8 per honest
  ciphertext, holds for every warden; nothing proves the seed itself was drawn at random. A
  decryption failure makes a malformed claim true, so it can exclude an honest ballot. That
  probability, over the ν ciphertexts of a ballot, is part of the honest-ballot exclusion budget.

What it does not trust: wardens for exclusions. An honest ballot has no valid complaint (up to the
ML-KEM decryption failure probability above), so no set of wardens can reject or exclude it, and
malicious voters can only get their own ballots rejected. A bad package is resolved during voting:
NACKed at custody, proved, uploaded, checked once by the hub and rejected, while honest packages are
logged without waiting; it costs the close nothing. What reaches the close is the residual: every
bad final package logged without a proof of its targeted warden at the close. That is a package
logged while the warden was offline at its admission (it proves it after catching up), one it NACKed
when its NACKs no longer held (at `max_held_per_warden`, ignored after strikes, or after
`nack_grace` because it was slow, or after `late_after` once marked late), and one re-admitted after `quarantine_timeout` because its
proving was behind. Only a residual larger than the targeted wardens can prove by `ready_deadline`,
aimed at the same ν − r + 1 wardens, fails the election (see "Sizing" under [Limits](#155-limits) for
the number). A Byzantine warden can still keep the hub waiting until `ready_deadline` by lowering
its progress count slowly; it cannot keep any honest Ready out.

### 7.4 Ballot policy

The ballot policy (`StarkElectionParams`: the wardens params, the ballot mode and `max_weight`)
travels with the election. `CreateElection` is `{params, census, organizer_sig, policy}`, `policy`
last (the hub reads the params off the front of the body) and at most `MAX_POLICY_LEN` = 8,192
bytes of `StarkElectionParams::encode`. It needs no signature of its own: `ballot_rules` in the
signed params binds every rule, `max_weight`, the packing and the lattice profile, so for given
signed params exactly one policy passes (`wardens_ballot::validator::policy_of`: strict decode,
then wardens params equal to the signed ones). `POST /v1/elections` requires the
`wardens-protocol` header, so an older client is refused `ProtocolVersion` before its body is
read.

The hub handles `CreateElection` in this order, each step refusing before the next: the organizer
allowlist on the leading params; the body, a policy over 8,192 bytes refused `BadRequest`;
`params.validate`; an existing election id; the committee connected; the organizer signature; only
then the policy against the signed params (`InvalidParams`), its prover budget (`ProverBudget`,
below), the census (`check_creation_census` with the policy's `max_weight`, then
`StarkElectionParams::check_census` in census mode, `CensusMismatch`) and
`PolicyValidator::register`. It stores the election and the policy bytes in one transaction
(`election_policies`, written once, never deleted); if that fails and no row of the election exists,
it unregisters the policy. A worker that reaches a terminal state unregisters its election. On start
the hub registers the stored policy of every election that is not terminal before it serves any
route or session; a policy that fails to register is logged at error level and that election refuses
every ballot (`InvalidProof`), and the hub still starts.

The prover budget. A voter proves on one thread, in the browser for the web SDK, and the prover's
memory grows with ν and the policy's width ([Measured numbers](#143-measured-numbers)).
`wardens_ballot::cost::prover_memory_estimate` estimates it from the size of every table's
low-degree extensions under the current profile, scaled to stay above the measured WASM runs
(`estimate_covers_the_measured_wasm_shapes` pins five, each within 12 % below it). The hub refuses a
policy whose estimate is over `WASM_PROVER_BUDGET_BYTES` (1 GiB) with 400 `ProverBudget`, and the
voter SDK (`wardens_circuit::voter::build_unsigned`, so the WASM SDK too, as `VerificationError`
`prover_budget`) refuses to start such a proof. Only policies with ν ≥ 15 and a wide T_ballot reach
it, such as 64 fields of 16-bit or wider values. This is an admission rule of the hub, not a
validity rule: `StarkElectionParams::validate`, the wardens and auditors do not check it, and an
election created before it, or by another hub, stays valid. Under `0xB7` a frozen copy of this
estimate also fixes the statement: T_prod takes chunks of 8 NTT positions when the copy with them
is within 1 GiB, else chunks of 16 (`wardens_ballot::layout::b7_rule_bytes`, STATEMENT.md
"Conventions"), so every prover and verifier derives one layout from the policy alone. The copy
never follows a recalibration of the estimate: `b7_chunk_rule_golden_vectors` pins its figure and
width on both sides of the switch.

A warden obtains the policy from the hub's policy route at the key ceremony and checks, registers
and stores it before it keys ([Eligibility and election setup order](#87-eligibility-and-election-setup-order)).
The hub's organizer allowlist is the only admission control: a warden keys every well-formed,
organizer-signed election its hub forwards, and no operator installs or inspects a policy by
hand; `warden policy --data-dir D --election ID` prints a stored one.

## 8. Ballot STARK

The voter proves, in WASM or natively, that the ballot package is well formed for its weight (its
census weight, or its credential's in CSP mode). The hub checks the proof before it admits the ballot, and every warden before it acks it.
The proof reveals nothing about the vote beyond what the package and the public weight already show.

The proof is a Plonky3 0.8.0 batch STARK over Goldilocks: four tables linked by LogUp buses, with
hiding FRI and BLAKE3 Merkle trees. There is no Poseidon anywhere in the build, and no Keccak or
SHAKE in the ballot statement.

### 8.1 What the proof shows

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
   `cost_from_weight` is set, `max_value_sum` otherwise. The weight is the voter's census or
   credential weight, a public input that the verifier supplies and checks to be in
   `[1, max_weight]` and equal to the weight the package header binds (`PackageWeight`).
2. The values are packed correctly. The `n` values, or `weight·v` when the election is
   weighted, go into a few field elements ("lanes"), `k` slots of `B` bits each (see
   [Packing](#85-packing)).
3. The package is a correct Shamir sharing of those lanes, committed. For each lane there is a
   polynomial `f` of degree below the threshold `θ`, with `f(0)` the lane, and warden `i` gets the
   share `s_i = f(i)`. For every warden there is an `r_i` with every coefficient in `[−127, 127]`
   such that `t0_i = A·r_i` and `t1_i = s_i + π(b·r_i)`, where `A` and `b` are the election's
   public matrix. So all the wardens' shares lie on one polynomial per lane, whatever the
   commitments hide.

The ballot's freshness and binding come from the package, not from a constraint: the package digest
(the wardens `pkg_digest` of the public form, each `cd_i = H("kem-ct", ct_i)` included) goes into
the public values, and the Fiat-Shamir transcript binds it.

The public inputs are the policy digest, the package digest, every `t0_i` (in NTT form, as the
package carries it), every `t1_i` and the voter's weight. The verifier rebuilds them from the
package, the census entry or credential and its own copy of the policy. It never reads them from the proof.
`crates/wardens-circuit/STATEMENT.md` lists them with their layout.

Who may vote, and with what weight, is not in the proof. The organizer's census lists
`(voter_id, weight)` and is fixed by the signed params, or in CSP mode the CSP key in the params
signs each voter's credential; `voter_id` is the hash of the voter's ML-DSA key, and every package
travels with that key and the voter's signature over the package digest. The hub at admission,
every warden before it acks a batch and any auditor on the log check the same things (wardens
`admission::check_eligibility`): the key hashes to the package's `voter_id`, that id is in the
census or the credential verifies, the package binds that weight, and the signature verifies. Only
then is the proof checked, with that weight.

### 8.2 Why ML-KEM and the seed are not in the circuit

The STARK does not prove that the ciphertext for warden `i` carries `K_i`, nor that `r_i` is the
expansion of the seed derived from it. It does not need to. Warden `i` checks both natively
(`check_share`): it decapsulates `K_i`, derives the seed, expands `r_i` and tests `A·r_i = t0_i`.
A passing check and a valid proof give two short openings of `t0_i`; unless they are equal they
solve MSIS ([Security contract](#151-security-contract)), so the warden's opening is the proven one and
the share it reads is the share the proof shows. A bad ciphertext or a wrong commitment only
stops that warden from opening the voter's own ballot, and then a [proven complaint](#10-proven-complaints)
excludes it. It cannot move another ballot or the tally. Leaving ML-KEM out keeps the proof small.

The ciphertexts are still bound to the proof, transitively: the package digest in the public
inputs covers each `cd_i`, and `cd_i` is the hash of `ct_i`. No constraint reads that digest; the
Fiat-Shamir transcript binds it. A relay that changes a `cd_i` gets the proof rejected. The proof
alone does not see a substituted private ciphertext, which travels beside the package: every user
of a `ct_i` first checks `H("kem-ct", ct_i) = cd_i` ([Custody](#25-custody)), so a relay that
swaps one cannot have an honest ballot excluded at the tally, even without the voter's signature
over the package. The hub keeps every ballot proof and
serves it with the log, so a voter or auditor can check them again
([Aggregate openings](#9-aggregate-openings)).

`crates/wardens-circuit/STATEMENT.md` is the exact statement: every table, column and constraint group
with its ID, and why each group is sound. The [Security contract](#151-security-contract) states the
assumptions of the whole scheme.

### 8.3 Tables

The proof has four tables. Each one does one job and passes values to the others over LogUp
buses with tagged tuples:

| Table | Rows | Job |
|---|---|---|
| T_ballot | 128 | Ballot-mode rules, packing |
| T_ntt | `max(128, next_pow2(18ν))` | The NTT of each warden's `r` in two stages, and the range of every coefficient of `r` |
| T_prod | `max(128, next_pow2(Cν))` | `t0 = A·r` slot by slot, `t1 = s + π(b·r)`, the Shamir polynomial through all shares, the public weight |
| T_range | 256 | The values `−127..127`, with multiplicities |

T_prod takes each warden's NTT values in `C = 256/w` rows of `w` positions. The suite fixes the
layout (`wardens_ballot::layout`): at `0xB7`, `w = 8` when the policy's prover-memory estimate with
it is within the 1 GiB budget and `w = 16` otherwise, and T_ntt packs seven of its range lookups
per LogUp column; at `0xB5` and `0xB6`, `w = 16` and three per column (STATEMENT.md).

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

The dotted `blind` ring is explained under [STARK security](#11-stark-security). Everything that depends on the policy is an
AIR constant, a preprocessed column or a periodic column (the election's matrix `Â` and `b̂`).
T_ballot's bit decompositions are sized from the policy: `b = bitlen(max_value − min_value)` bits
per value (one decomposition when the range is `2^b − 1`, a Boolean check when it is at most 1)
and `c = bitlen(limit_max − min_value_sum)` bits for the cost, with `limit_max` the `max_weight`
under `cost_from_weight` and `max_value_sum` otherwise (STATEMENT.md §R-BAL).
Prover and verifier derive it from the policy and the election id, never from the proof, so the
setup is built once per election and cached.

### 8.4 Parameters and limits

The policy (`wardens_ballot::params::StarkElectionParams`) holds the wardens election parameters, the
ballot mode and `max_weight`. The organizer-signed params carry its rules as `ballot_rules`
([Ballot rules](#86-ballot-rules)). `validate` refuses anything outside these bounds:

- `n` (number of fields): 1 to 64. With `unique_values`, at most 32 (the check is quadratic) and
  at most `max_value − min_value + 1`, or no ballot could satisfy it.
- Cost exponent `e`: 1, 2 or 3.
- `1 ≤ max_value < 2^20` and `min_value ≤ max_value`.
- `n · max_value^e`, `max_value_sum` and `min_value_sum` are all below `2^62`. Every value, cost
  and comparison in the proof is then an exact integer, with no wrap-around modulo `p`.
- `max_value_sum ≥ 1` unless the cost limit is the weight. A zero never turns the limit off.
- Some cost must satisfy the bounds (`PolicyError::CostUnsatisfiable`): with the smallest and
  largest cost of a ballot in range (for `unique_values`, of `n` distinct values), and the limit
  `max_weight` under `cost_from_weight` or `max_value_sum` otherwise, `min_value_sum` must not
  exceed the largest cost or the limit, and the smallest cost must not exceed the limit.
- `weighted` and `cost_from_weight` cannot both be set.
- `1 ≤ max_weight ≤ 2^32 − 1`. Up to 16 wardens, threshold `θ ≤ ν`.
- Voter cap (census size or `max_voters`) up to 1,000,000 (the wardens `MAX_CENSUS`). The proof has
  no capacity of its own: it covers one ballot, and the tally is checked by the aggregate opening,
  not by a proof.
- At most 24 lanes (`L`, below), which bounds the width of T_prod. With one slot per lane
  (`B ≥ 32`, any weight bound of `2^32 − 1`), 24 fields give 24 lanes and 25 are refused
  (`PolicyError::Lanes`); 64 approval fields at `N = 10^6` take 22.
- The wardens params must be version 5 (the lattice profile). `validate` refuses any other
  version (`PolicyError::ParamsVersion`).
- Inside these bounds the tallest table has 512 rows (T_ntt from ν = 15). The security test
  covers the shapes that set the tallest table, the widest batch and the most constraints, and
  at each the ballot proof keeps at least 100 proven bits under the DKT26 accounting and under
  BCHKS25 in both its readings ([STARK security](#11-stark-security)).

### 8.5 Packing

The lanes add up over all voters, so a slot must hold the tally, not just one ballot:

```
S_max = max_value · (weighted ? max_weight : 1)    largest value one ballot puts in a slot
T_max = N · S_max                                   largest slot tally (N the voter cap)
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

### 8.6 Ballot rules

The wardens `ElectionParams` carry `ballot_rules`, a digest the wardens crates treat as opaque.
Here it is `wardens_ballot::params::ballot_rules(mode, max_weight, voter_cap)`:

```
ballot_rules = BLAKE3 derive_key("vocdoni-wardens-stark v1 ballot rules",
    0x02 || 0xB7 0xC6 || n || min_value, max_value, max_value_sum, min_value_sum,
    max_weight (u64 LE) || e || flags || B || k || L || profile (40 bytes))
```

`0x02` is the rules encoding version. `0xB7 0xC6` are the version bytes of the ballot and
complaint proofs (`PROOF_SUITE`; each crate asserts its own at compile time), so the digest also
names the statements, their table layout, the FRI profiles and the opening flow the election
needs. Earlier elections carry the same digest over `0xB5 0xC5`, `0xB6 0xC5`, `0xB6 0xC6` or
`0xB7 0xC7` (`LEGACY_PROOF_SUITES`); the policy takes its suite from the digest its params carry, and the
ballot verifier picks the proof version, the layout (`wardens_ballot::layout`), the FRI profile and
the opening flow from that suite, never from the proof. So does the complaint verifier: hubs and
wardens (`WardensComplaintVerifier`) take the current `0xC6` only, and an auditor
(`AuditingComplaintVerifier`, in the SDK, WASM and CLI checks) binds each election's policy to its
signed params first and takes only the complaint version that policy's suite names, so a `0xC5` or
`0xC7` complaint counts only in an election whose rules name it, and a `0xB7 0xC7` election refuses
a `0xC6` one. Without a policy an auditor checks complaints under the current suite, and a `0xC5`
or `0xC7` one gets no verdict: the full check reports `incomplete`, and the WASM `verify_rejection`, which takes the
policy bytes when the caller has them, fails with reason `incomplete`. `flags` packs `unique_values`,
`cost_from_weight` and `weighted` in bits 0 to 2; `B`, `k` and `L` are the [packing](#85-packing).
`profile` is `wardens_crypto::lattice::profile_bytes`: the profile id, `d`, `n`, `m`, the bound,
`σ` and the digest of the sampler table, so a verifier only serves elections under the lattice
profile it was built with. The params themselves are not in the digest, which they carry. The
organizer signs it with the rest of the params in `CreateElection`, so an election has one set of
rules: a policy whose rules hash to anything else fails `validate` (`PolicyError::BallotRules`),
and `StarkValidator` refuses every ballot of params whose `ballot_rules` is not its registered
policy's. The hub, the wardens and the daemons use `StarkValidator::new`, which registers a policy of
the current `PROOF_SUITE` only, so no new election takes the proofs of an earlier suite; the SDK verifier, the WASM
verifier and the CLI use `StarkValidator::auditing`, which also registers `LEGACY_PROOF_SUITES` and
so still checks earlier elections.

### 8.7 Eligibility and election setup order

In census mode the census is a registration census of `(voter_id, weight)` entries, sorted by voter
id, and the only source of eligibility and weights. The census root in the organizer-signed params
commits to it, weights included, so it cannot change once the election exists. The organizer builds
it before the election (the [`csp` crate](#12-credentials-csp) is one way to enrol voters); the hub
serves it, and every warden and auditor checks it against the params before using it. A voter gets
its weight from the organizer or from the census list.

The order is: compute the election ID, collect the voter IDs and weights, fix the census, put
`ballot_rules(mode, max_weight, census_size)` and the wardens shape (`packing::wardens_shape`)
into the params, build the policy and check the census against it with
`StarkElectionParams::check_census`, then create the election with the policy in `CreateElection`:
the hub registers it with its `StarkValidator` before it creates anything, and every warden fetches it at
the key ceremony ([Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)). `check_census` refuses a census the params do not
commit to, a weight above `max_weight` (no proof can carry it, so that voter could never vote),
under `cost_from_weight` a weight below the larger of `min_value_sum` and the cheapest ballot's
cost (`CensusBelowCost`: that voter could cast no ballot). A CSP election has no census to check: its CSP must not issue a weight
below that floor, and a voter with one gets `CostAboveLimit` from its own prover. The hub at creation and every
warden at the key ceremony also run it themselves, through their validator
(`BallotValidator::check_census`, which `StarkValidator` answers with the registered policy's
`check_census`), and refuse a census weight above their validator's `max_weight`: a census it
refuses gets `CensusMismatch`, and no election or key. A
voter enrolled after the census was fixed is refused as not in the census; enrol it with CSP mode
instead.

A warden at a key ceremony request (`KeyCeremonyRequest` is unchanged): validates the params and
verifies the organizer's signature; returns its stored key if the election is stored, with no
fetch; otherwise fetches the policy from the hub's policy route (`HubApi::policy`, at most
`MAX_POLICY_LEN` = 8,192 bytes), decodes it strictly and requires its wardens params to be the
signed params (`wardens_ballot::validator::policy_of`), fetches the census and checks it against
the params and the policy (`check_creation_census` with the policy's `max_weight`, then
`StarkElectionParams::check_census`), registers the policy with its validator
(`PolicyValidator::register`), and stores params, key, census and policy bytes (table
`election_policies`) in the one transaction that inserts the election row, after the seed is
durable. A failed fetch or check answers the request with an error and keys nothing; the hub's
repeated request retries it until `ceremony_timeout`. On start a warden registers the stored
policy of every election it holds before it connects, and never fetches a policy for an election
it has stored; a stored policy that no longer registers is logged and that election's batches get
no ack. The purge of a destroyed election deletes its policy with the rest of its data
([Retention](#137-retention)).

In CSP mode there is no census to fix first: put the CSP key and `max_voters` in the params, derive
`ballot_rules(mode, max_weight, max_voters)` and the shape from that cap, build the
policy and send it with the election (`Organizer::create_csp_election`). `describe_policy` prints the
eligibility mode, the voter cap and a BLAKE3 hash of the CSP key, so an operator who reads a stored
policy (`warden policy`) sees which CSP it trusts. A voter's weight is its credential's.

### 8.8 Who verifies ballot proofs

An election under the ballot STARK is verified: the hub and every warden run `wardens_circuit::validator::StarkValidator`
with the weight of the package's voter (census or credential), and admit or ack a package only with a valid proof
for that weight (see [Aggregate openings](#9-aggregate-openings)). A warden checks each proof once, when it fetches
the body (announced or offered), and keeps only the verdict: the package in its verified set, or the body's address
and code if it failed ([Custody](#25-custody)); it keeps no proof, and an offer reuses the verdict, since the package
digest binds every public value the check read. The voter SDK
(`wardens_circuit::voter::build_ballot`, which takes the ballot's `cast_at`) verifies its own proof
before it returns the envelope, because one bad envelope makes the hub reject its whole batch.

## 9. Aggregate openings

A voter can check that its ballot was counted without trusting the hub. The election's params
carry `FLAG_VERIFIED` ([Verified mode](#7-verified-mode) and [Verified tally](#72-verified-tally)), and the
policy is registered with that flag, so it is part of the circuit's params digest. Then:

- The hub and every warden run their own `StarkValidator`. A warden acks custody of a batch only
  after every package in it passes the eligibility check, its ballot proof verifies, for the
  voter's weight, against the package it stores, and its own seed opens the package's
  commitment `t0_i`.
- A package a warden cannot open is resolved at admission: the warden NACKs it at custody, the
  hub holds it in quarantine and logs the rest of the batch at once, and the warden's complaint
  proof rejects it during voting ([Proven complaints](#10-proven-complaints)).
- After the close each warden signs a Ready that lists the final packages it still cannot open
  (the residual, for example packages logged while it was offline), each with a complaint proof.
  The hub freezes on a quorum r = ⌊(ν + θ − 1) / 2⌋ + 1 of Ready messages (ν = 5, θ = 3: 4), and
  r wardens sign the freeze over the counted set: each voter's final package, minus the packages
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

### 9.1 What Counted establishes

`Counted` establishes that the receipt's package is in the log under the freeze certificate of
r wardens, that it is its voter's final package and not excluded, and that every published
partial opens the commitment sum of the counted entries the voter rebuilt from the logged
packages. So the published tally contains the ballot's shares exactly as its ballot STARK bound
them, and every counted ballot passed the STARK at each warden that acked it. The SDK checks the
eligibility of every logged package from the log and the census, always. To do so it downloads
every logged envelope: the package with the voter's key and signature (5,261 bytes on top of the
package), and in CSP mode the credential signature, 3,309 bytes more. Given a
`StarkValidator`, it also fetches every logged package's ballot proof and verifies it with the
voter's weight, so ballot validity need not rest on
the wardens (`fetch_verified_election_data(.., true)` and `Some(&validator)`).

### 9.2 What stays trusted

- Liveness. The hub can stall or drop a ballot before custody (the voter then has no custody
  certificate and resubmits). The freeze needs r Ready messages and r acks, so ν − r wardens may
  be down at the close (ν = 5, θ = 3: one). Voters can fail the election only with more
  residual bad packages than the targeted wardens can prove before `tally_deadline`
  ([Proven complaints](#10-proven-complaints)).
- Eligibility. The organizer's census decides who may vote and with what weight. It is public and
  fixed by the signed params, so anyone can check it, but no second party confirms it: how the
  organizer enrolled the voters (a CSP, for example) is not checked at vote time. In CSP mode the
  CSP key decides, during the election; every used credential is public afterwards.
- A late option on a bad ballot. A voter that sends a bad ciphertext on purpose, with the warden
  it targets (which can leave its complaint out) or with the hub (which picks the Ready messages
  in the freeze), decides after the close whether that one package counts.
- Complaint soundness and seed choice. A false complaint would censor one ballot, so exclusions
  rest on the complaint proof's soundness (107.06 bits conjectured; 105.05, 101.99 and 100.20 proven
  under DKT26 and the two BCHKS25 readings; see
  [STARK security](#11-stark-security)). The complaint proves that the warden's key is ML-KEM KeyGen of its
  seed `d`, so the decryption failure bound of an honestly generated key, 2^-164.8 per honest
  ciphertext, holds for every warden; nothing proves that the seed itself was drawn at random.
- Assumptions of the aggregate check. An accepted wrong sum yields an MSIS solution, and the
  ballot proofs are assumed to have joint knowledge extraction. The [Security
  contract](#151-security-contract) states these, the lattice parameters and the sampler budget.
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

### 9.3 Constant time

Constant time. The native lattice operations in `wardens-crypto` (field arithmetic, the NTT, the
sampler scan, the seed derivation, the opening sums) are constant time on secret data; the
STARK provers are not claimed constant time. The ballot prover indexes a range table by the
coefficients of `r`, and proving branches and allocates on witness data, so it MUST run where
timing and cache observers cannot see it (STATEMENT.md "Zero knowledge"; [Security
contract](#151-security-contract)).

### 9.4 Test coverage of verified elections

Most unit and integration tests run on a fake checker, `wardens_ballot::testing::DigestBoundProof`
(feature `testing`, enabled only from dev-dependencies): its proof is a hash that binds the election
id, the package digest and the weight, with the domain string `wardens-test-proof-not-for-release`.
It fakes proofs only; policy checks run for real. `scripts/no-test-hooks.sh` fails if that string
or a test hook is in a release binary. The suites below, the simulator smoke run and the SDK
suites use real proofs.

The test is `crates/wardens-e2e-verified/tests/verified.rs`, on a real hub and five warden nodes in one process
with the real ballot and complaint proofs. The main run has ν = 5, θ = 3 and 12 weighted voters
in three batches with two revotes, every warden with its own `StarkValidator`. Six forged
envelopes are refused at admission first: another voter's proof, no proof, a flipped proof bit, a
valid proof for a weight other than the census weight, a voter outside the census and a bad voter
signature. It then checks a freeze with all five Ready messages and four acks, the checked
aggregates (the hub waits after the θ-th for the others), `verify_verified_election`, `Counted` for every
voter's last receipt, `NotCounted(Superseded)` for the overwritten ones and `NotFound` for a
random digest, each with the SDK's ballot audit, which a mirror's altered ballot proof fails.
Further runs cover: ν = 16, θ = 9 with weights and revotes; all ten θ-subsets of the five
aggregates decoding to the same tally; a warden that publishes a wrong `S` or a wrong `R`, refused
by the hub, and an `R` above the bound, refused by the auditor; a swapped ciphertext; a proof or
package from another election; a replayed package; a hub that alters a package in a custody offer; and
a `cost_from_weight` election with census weights 1 and 3, where a weight-1 voter's ballot of
cost 3, validly proved for weight 3, is refused (`InvalidProof`). The complaint runs are under
[Proven complaints](#10-proven-complaints).

### 9.5 Capacity

Aggregate openings carry no capacity rule and no proof; the voter cap `N` bounds the counted set
([Voter cap](#53-voter-cap)), at most the wardens' `MAX_CENSUS`. A warden's partial still costs one
re-decapsulation and one re-derivation of `r` for every counted package, about 0.73 ms each
(`check_share`) and about 1.44 ms of warden CPU per counted package over the whole tally as measured
end to end (BENCHMARK.md), run on up to `MAX_PROOF_THREADS` (32) threads, fewer on a machine with
fewer cores; each thread sums its own openings and the parts are merged. `tally_deadline` MUST
therefore cover `N × 1.5 ms / threads` plus the close and freeze: about 24 CPU-minutes for
`N` = 10^6.

## 10. Proven complaints

The ballot STARK binds the ML-KEM ciphertexts (through `cd_i`) and the commitments but proves neither that `ct_i`
carries `K_i` nor that the committed `t0_i` opens with the seed derived from it
([Why ML-KEM and the seed are not in the circuit](#82-why-ml-kem-and-the-seed-are-not-in-the-circuit)),
so a voter can send a valid ballot proof whose package warden `i` cannot open. That warden proves
a complaint with `crates/wardens-complaint`: a zero-knowledge STARK of what FIPS 203 decapsulation of
`ct_i` under its key gives, one of two claims. Public: the warden's signed `ek`, `ct_i`, `i` and
ctx, all rebuilt by the checker from the verified key set and the logged package. Private:
KeyGen's seed `d`, from which the proof re-derives the key `ek` encodes, and every intermediate
value. A complaint is checked only if `H("kem-ct", ct_i) = cd_i` of the package's public form, for
the `ct_i` its blob carries.

### 10.1 Seed and malformed claims

- A seed claim. `ct_i` re-encrypts under the warden's key, and `s = SHAKE256(76 02 06 i ‖ K' ‖
  ctx)[0..32]` for the decapsulated key `K'`. The seed is published with the proof. The checker
  excludes the package only after a public mismatch check: it expands `r` from `s` and finds that
  `A·r ≠ t0_i`. If `s` opens `t0_i` the claim excludes nothing, and the wardens wrapper refuses to
  prove it.
- A malformed claim. `ct_i` is not an encryption the warden's key re-encrypts, so decapsulation
  gives the implicit-rejection key `J(z || ct)`. The claim excludes the package on its own, and
  that fallback key is never computed, proved or published.

An honest package has no valid complaint (decryption failure 2^-164.8 for an honestly generated
key). What a seed claim reveals is the warden's randomness `r_i` for that one ballot and so its
attempted share, which on a well-formed ballot is its actual share: that is why the wrapper never
proves a complaint about a package its own seed opens, and why a seed claim about a package that
opens excludes nothing. KEM shared keys are never published. A copied ciphertext under another ctx
gives a seed other than the victim's, which does not open the copied commitment: the copy is
excluded and the victim's seed stays private. Its complaint blob does publish the victim's `ct_i`,
the copy's own: a ciphertext is private only toward the public archive, and an honest voter's
`ct_i` is published once someone copies it into a package that warden `i` then proves bad. That
reveals nothing more while `K_i` stays secret ([Privacy](#153-privacy)).

The seed is derived from `(K', ctx, i)` alone, so one seed claim opens every package made under
the same `(ct_i, ctx)`, which a voter that reuses its nonce and ciphertext can produce. Wardens
refuse such a replay before they open anything: an offer holding a digest already in their log, or
a `(voter_id, nonce)` already there under another digest, pending packages included, is refused.
The hub refuses a `(voter_id, nonce)` already logged or quarantined under another digest
(`ReusedNonce`). That closes every order in which the honest package P1 is logged first. One
order stays open, "P2 first": someone who can sign for the voter copies P1's header and
ciphertexts into a package P2 whose commitments do not open, and gets P2 quarantined and proved
before P1 is logged. The seed claims about P2 carry P1's seeds, so θ of them reveal P1's vote, and
a malicious hub can still log P1 afterwards, since no warden logged P2. This needs the voter's
signing key in the attacker's hands and a malicious hub (or one that sees P1 before it logs it),
and that attacker can already replace the voter's vote. Closing it needs a zero-knowledge proof
that the seed does not open, a second complaint circuit. `wardens_complaint::wardens` plugs the proof into the wardens
`ComplaintProver` and `ComplaintVerifier` traits, refusing an index outside `1..=ν`. A complaint
travels as one blob, `0x03 || ct_i || seed || proof` or `0x04 || ct_i || proof`.

### 10.2 Zero knowledge of complaints

The witness is the warden's decapsulation key for the whole election, proved on statements a
voter chooses, so each proof is zero knowledge on its own: hiding FRI with salted Merkle leaves,
the blind ring over the LogUp terminals, only the statement digest as public value, prover
randomness hedged with the seed and the statement (a broken OS RNG alone cannot repeat salts), and
witness code with a fixed shape that does not branch on secrets (`crates/wardens-complaint/README.md`,
"Zero knowledge"). The prover is not claimed constant time as a whole.

### 10.3 Complaint proof cost

Complaint proof cost (BENCHMARK.md, one complaint per proof):

| Profile | Prove, 1 thread / 32 threads | Verify, first / cached setup | Proof | Peak RSS | Conjectured / proven bits (DKT26, BCHKS25, BCHKS25 literal) |
|---|---|---|---|---|---|
| P32x4, 36 queries, PoW 20 / 8 / 20 (`0xC6`) | 1.66 to 1.74 s / 0.30 to 0.32 s | about 30 ms / 6 ms | 2.0 MB | 1.12 to 1.16 GB | 107.06 / 105.05, 101.99, 100.20 |
| P64x4, 30 queries, PoW 20 / 9 / 21 (`0xC7`, earlier elections) | 3.0 to 3.1 s / 0.53 s | 28 to 38 ms / 6 ms | 1.70 MB | 2.20 to 2.24 GB | 107.06 / 104.90, 101.95, 100.14 |
| P16, 45 queries, 14-bit batch PoW (`0xC5`, earlier elections) | 0.92 s / 0.21 s | about 30 ms / 7.5 ms | 2.44 MB | 0.58 GB | 107.06 / 100.48, 97.73, 95.08 |

The `0xC6` grinding, 20 / 8 / 20 bits, is the cheapest P32x4 setting that clears 100 proven bits
on the weakest round under each accounting: a query fewer or a bit less at any site falls below
(`complaint_keeps_100_bits`). The `0xC7` complaints of `0xB7 0xC7` elections (P64x4, 20 / 9 / 21,
0.14 bit of margin on BCHKS25 read literally) are 15 % smaller but need about twice the memory, so
a warden proved about half as many in parallel before the close, which made failing an election
with forced complaints cheaper; complaints are rare, so their size matters less. They are verified,
never made.

### 10.4 Resolution at admission

Complaints are resolved at admission ([Admission-time complaints](#721-admission-time-complaints)).
Before it acks a batch each warden opens every package; if one does not open it acks
nothing and sends a signed `CustodyNack`. The hub moves the NACKed packages to a quarantine, logs
the rest of the batch at once, and each held package's status says so (`Quarantined`). The warden proves the complaint in the background and
uploads it during voting; the hub checks it once and rejects the package for good.
`GET /packages/{digest}` then answers `Rejected { index, proof }`, which anyone checks with
`wardens_sdk::verify_rejection` against the verified key set. After a custody quorum the batch
commits once every connected warden whose NACK still counts has answered, or after `nack_grace`
(10 s), or `late_after` for a warden marked late ([Admission-time
complaints](#721-admission-time-complaints)); a warden that leaves `silent_batches` (3) first offers
in a row unanswered by their commit is flagged silent and not waited for until a signed answer to a
recent offer clears the flag. A
held package with no valid complaint after `quarantine_timeout` (2 min) is offered again (its
NACKing wardens then ack nothing and q others must), one re-admission offer per worker step
between queued batches, windows of held packages and packages offered alone in turn, and stays
held until a batch logs it; one not logged backs off (2, 4, 8, 16, then every 32 min). A close
requested while packages are held answers `Ready` and runs once none is, waiting at most
`tally_deadline` from the close request or the scheduled end. So a lying NACK delays an honest
ballot and keeps it out only if re-admission is still behind when the close runs: a liar's 1,000
held honest packages need about 30 re-admission offers, a minute or two at release speed
([Admission-time complaints](#721-admission-time-complaints)). Abuse is bounded: a full
quarantine (`max_quarantine`, 10,000) refuses the package (`Refused { QuarantineFull }`); one
warden's NACKs hold at most `max_held_per_warden` (1,000)
packages; each package it NACKed that is logged without its valid complaint is a strike, and at
`max_unproven_nacks` (8) unreversed strikes its NACKs are ignored until late proofs reverse them;
a voter with `max_rejected_per_voter` (3) rejected packages has the next ones refused
(`TooManyRejected`).

Two voters sending bad ciphertexts to disjoint sets of ν − θ wardens cannot fail the election:
one valid complaint rejects a package, and every warden that cannot open it can prove one, so every
warden can open every logged package unless it missed that package's admission. A lying warden
gains nothing: its complaint over an honest package does not verify, and the hub refuses it for the
rest of the election.

### 10.5 The residual

The residual is what reaches the close: every bad final package logged without its targeted
warden's proof. That is a package logged while the warden was offline at its admission (it proves
it after catching up, and its Ready lists it for exclusion at the freeze), one it NACKed when its
NACKs no longer held (beyond `max_held_per_warden`, after `max_unproven_nacks` strikes, or later
than `nack_grace`, or than `late_after` once it is marked late), and one re-admitted after `quarantine_timeout` because its proving was behind
(more than about 500 bad packages aimed at it within one `quarantine_timeout` with 4 proving
slots). Bad packages sent while every warden is online and keeping up cost the close nothing.

With r complete Ready messages the hub freezes at `ready_deadline` (default 30 min after the
close) at the latest, leaving out the Ready of a warden still proving; with fewer it keeps
waiting, until `tally_deadline` (default 1 h after the close). So the election fails only if, for
each of ν − r + 1 targeted wardens, its residual exceeds what it proves before `tally_deadline`,
less the time the freeze acks need, and only while q of the other wardens can
still ack those packages at admission ("Sizing" under [Limits](#155-limits)). A warden proves about
`proving_slots` / 1.7 complaints a second: in 30 minutes about 4 × 1800 / 1.7 ≈ 4,200 packages
with 4 slots and 33,900 with 32 (each slot needs about 1.25 GiB; a 24 GB container gets 15, about
15,900 by `ready_deadline`). Each bad package needs its
own census entry or credential, the voter's signature and a valid ballot proof, and names its
`voter_id` publicly.

### 10.6 Test coverage of complaints

Runs in `crates/wardens-e2e-verified/tests/verified.rs` use the real ballot and complaint proofs at ν = 5, θ = 3:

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

## 11. STARK security

- Proof system. Plonky3 0.8.0 (`=0.8.0`): `p3-batch-stark` (vendored, with the quotient-degree
  cache of `crates/wardens-circuit/UPSTREAM-p3-batch-stark.md`) with `p3-lookup` LogUp, Goldilocks
  with its quadratic extension, AIR constraint degree at most 3 (the packed LogUp fraction
  constraints reach 4, within the quotient chunks of `log_blowup = 4` and of the ballot's 6). The
  FRI parameters are fixed in the code (see "FRI profile"), not chosen by a proof or a policy.
- Zero knowledge. Hiding FRI PCS (two random codewords) and a hiding Merkle MMCS over BLAKE3
  with salted leaves. The Fiat-Shamir challenger is BLAKE3 as well. Proving salts and blinding
  come from OS entropy (`getrandom`, `crypto.getRandomValues` in the browser), hedged: each seed is
  `BLAKE3` under the tag `stark-hedge` of 32 fresh OS bytes and a mix, which for the ballot prover
  is `h_secret("ballot-hedge", seeds || Shamir coefficients || package digest)`, so a broken OS RNG
  alone cannot repeat salts across two statements. Proving fails if entropy is missing; a fixed
  seed exists only in tests. Every table is at least 128 rows, more than the hiding budget at 31
  queries needs (`2 · (31 + 2 · 2) = 70`; the legacy profile's 46 queries need 100). On the
  combined codeword FRI reveals the 16 final coefficients and `arity − 1` siblings per query and
  round: 233 values at the smallest statement (256 rows, rounds of arity 4, 4, 2), 338 under the
  legacy profile, against the random codeword's 512 unknowns (`ring_has_all_four_tables`).
- Blind ring over the lookup terminals. A LogUp proof publishes each table's running sum, and
  that sum could leak the private values sent on a bus. Every table therefore sends a fresh random
  pair to the next table in a ring and receives one from the previous table. Each published sum
  is then uniformly random among sums that add to zero. Tests show the unmasked sum can be
  recomputed with the ring off and cannot with it on, for every table. The masks are uniform
  only while the LogUp combiner `β` lies outside the base field (it does except with probability
  about 2^-64): the prover replays the transcript and proves again with fresh randomness if it
  does not, and the verifier rejects such a proof (STATEMENT.md §BLIND).
- Soundness. The conjectured figure assumes the proximity-gap conjecture for Reed-Solomon codes
  and is what deployed STARKs quote. The proven figure uses the list-decoding (Johnson) regime
  and a correlated-agreement theorem that counts the exceptional folding and batching challenges,
  under three accountings. DKT26 (Dao, Kominers, Thaler, ePrint 2026/2056, Theorem 5.12 with
  Appendix B.1–B.2, a 2026 preprint) counts `8·n·(m + 1/2)^3 / (3ρ)` per degree of the curve;
  it is what Plonky3's security module charges. BCHKS25 (Ben-Sasson, Carmon, Haböck, Kopparty,
  Saraf, ePrint 2025/2055, Theorems 4.2 and 4.6 for curves, 1.5 for lines) counts
  `(2(m + 1/2)^5 + 3(m + 1/2)·γ·ρ)·n / (3ρ^1.5) + (m + 1/2)/√ρ`, read two ways: at the `m` its
  proof (§3.2) and Theorem 1.5 need, `√ρ/(2η)`, and literally, at the `m = ⌈√ρ/η⌉` Theorems 4.2
  and 4.6 print (twice as large, `η` the distance below the Johnson radius). Each proven figure is the weakest round: the minimum over
  the ALI, DEEP, FRI query, FRI commit (per folding round), batch-combination, LogUp and collision
  terms, each with the grinding placed before its challenge; the union bound over every term and
  every folding round is lower. `crates/wardens-circuit/src/security.rs` computes all three on the real
  batch (all four tables, LogUp fingerprint included, with the degree and quotient chunks measured
  on the setup's packed lookups), its DKT26 figure checked against Plonky3's, and a unit test
  (`security_bound_holds_on_supported_shapes`) fails below 100 conjectured bits or below 100
  proven bits under any of the three, at 27 shapes up to 16 wardens, 24 lanes and 64 fields, and
  fails if one query fewer still passes. The `0xB7` ballot proof has 104.88 to 106.46 proven bits
  under DKT26 (bound by the LogUp or the FRI query term; union bound 103.59 to 104.89), 102.97 to
  104.07 under BCHKS25 at its proof's `m` (bound by the batch, FRI query or FRI commit term; union
  bound 101.72 to 102.69) and 101.37 to 101.49 under BCHKS25 read literally (bound by the FRI query
  or commit term; union bound 99.53 to 100.67), and 104.88 to 107.11 conjectured (bound by the
  LogUp term), each at the chunk width its rule gives the shape; at the other width the weakest
  rounds are 104.88, 103.02 and 101.37. The `0xB6` proofs of earlier elections keep 104.96, 100.78
  and 100.13 (union bound 102.91, 98.88, 98.38). The accounting charges the preprocessed columns
  the compact openings leave unopened, so it is conservative there. These are individual-proof
  classical estimates.
- FRI profiles. The `0xB7` ballot proof uses P64x4q29: blow-up 64 (`log_blowup = 6`), 29 queries, a
  22-bit proof of work on the queries (the prover grinds about 2^22 hashes), a 23-bit one on the
  batch combination, a 12-bit one on each commit-phase round, 4-to-1 folding (`max_log_arity = 2`),
  a final polynomial of 128 coefficients (`log_final_poly_len = 7`, the largest every table's
  height allows) and Merkle caps of height 4: every commitment is 16 digests and openings stop 4
  levels below the root. The shortest committed tree has more than 4 levels, so every cap holds
  exactly 16 digests and the decoder refuses any other count (`WireError::Cap`), as p3 reads only
  the digests it indexes. Its openings are compact (vendored `p3-batch-stark`,
  `CommonData::enable_compact_openings`): each table's quotient chunks are committed as one matrix,
  every chunk keeping its random columns, and no preprocessed trace is opened. The verifier keeps
  the public preprocessed traces of its setup and evaluates at `ζ` the polynomial the hiding PCS
  commits for each (degree `< 2h`, zero rows interleaved), refusing a `ζ` in that domain; the
  preprocessed commitment is still absorbed in the transcript. The flow is the verifier's setup's,
  so a proof of the other flow is refused by shape (`the_opening_flow_follows_the_verifiers_setup`).
  Earlier elections' proofs use P64x4 (`0xB6`: 31 queries, PoW 20 / 8 / 19, a final polynomial of
  16 coefficients, caps of 32 digests) and P16x4 (`0xB5`: blow-up 16, 46 queries, 16-bit query and
  batch proofs of work, none on the commit phase, one-digest commitments; 100.18 to 100.62 proven
  bits under DKT26, 97.77 and 94.70 under the two BCHKS25 readings), both with chunks of 16,
  packing 4 and upstream openings; they are verified, never made. The complaint proof (`0xC6`)
  uses P32x4: blow-up 32, 36 queries, query, commit and batch proofs of work of 20, 8 and 20 bits,
  4-to-1 folding, a final polynomial of 16 coefficients and caps of 32 digests, upstream openings.
  It has 105.05 proven bits under DKT26 (bound by the FRI query term; union bound 103.05), 101.99
  under BCHKS25 at its proof's `m` (FRI query; 100.69) and 100.20 read literally (FRI commit;
  97.94), and 107.06 conjectured (LogUp), for a seed and a malformed claim by every warden index
  (`complaint_keeps_100_bits`; the index is an AIR constant, so ν does not change the shape).
  Earlier elections' complaints use P64x4 (`0xC7`: blow-up 64, 30 queries, PoW 20 / 9 / 21; 104.90,
  101.95 and 100.14) and P16 (`0xC5`: binary folding, 45 queries, a 16-bit query and a 14-bit
  batch proof of work, one-digest commitments; 100.48 under DKT26, 97.73 and 95.08 under the two
  BCHKS25 readings); auditors verify them for elections whose suite names them, nothing makes them.
  None reaches 128 bits.
- 100 proven bits. The ballot proof has at least 104.88 proven bits under DKT26, 102.97 and
  101.37 under the two BCHKS25 readings (weakest round; 101.72 and 99.53 summed over the rounds) and
  104.88 conjectured; the complaint proof 105.05, 101.99 and 100.20 (weakest round; 103.05, 100.69
  and 97.94 summed) and 107.06. Every exclusion and the ballot validity behind the tally rest
  on these figures.
- Constant time. The STARK provers (ballot and complaint) are not claimed constant time: the
  ballot prover's range histogram is indexed by the coefficients of `r`, and trace generation
  branches and allocates on witness data. The native lattice operations of `wardens-crypto`
  (field arithmetic, NTT, sampler, seed derivation, opening sums) are constant time on secret
  data. The provers MUST run where timing and cache observers cannot see them.
- Sampler and known answers. The commitment randomness `r` is a discrete Gaussian sample from an
  integer table, with a statistical distance to the ideal truncated Gaussian below 2^-186.5 per
  coefficient (budget and certificate: [Security contract](#151-security-contract)). The known answers for
  the NTT, the matrix, the sampler, the seed and the commitment are `wardens_crypto::lattice::kat`;
  they run under wasm32 (`scripts/wasm-kat.sh`, which builds the wasm library,
  wraps it with wasm-bindgen and runs `crates/wardens-wasm/kat.mjs`) and natively
  (`known_answers_pass_natively`).
- No quantified quantum security. The primitives are post-quantum (hash-based STARKs over BLAKE3,
  ML-KEM-768, ML-DSA-65, SLH-DSA, SHAKE256), but no bound here covers the system against a
  quantum adversary: the bit figures are classical, the STARKs have no quantum-random-oracle
  analysis, and a 256-bit hash gives about 2^85 generic quantum collision queries.
- Binding. The policy digest is a public value, so a proof is bound to one election's
  parameters, and those params carry the signed `ballot_rules`. The weight is a public value from
  the census or the credential, and the package header binds it: a constraint ties it to the weight the ballot is packed and limited with, and the
  verifier refuses one outside `[1, max_weight]` or other than the header's, so a proof made for
  another weight fails. Everything else public comes from the package. The verifier recomputes the
  package digest from the public form, so a proof covers the whole package, the nonce and each
  `cd_i` (so, transitively, the ML-KEM ciphertexts) included; no constraint reads the nonce or
  `ctx`.
- Untrusted input. Proofs above 4 MiB (`MAX_PROOF_BYTES`, one constant for the protocol and the
  circuit, at least twice the largest honest proof) are refused before decoding. Decoding is strict
  (version byte, exact framing, the canonical encoding only), reads the instance count before it
  builds any instance, and may build at most `DECODE_MEMORY_PER_BYTE` (3) bytes of memory per proof
  byte (`WireError::DecodeMemory`), for ballot and complaint proofs alike; honest proofs need 1.1 to
  1.5 (1.25 for a `0xB7` ballot proof, 1.44 at `0xB6`). The validator never panics (it also catches unwinds), and library crates forbid `unsafe` and
  never `unwrap` untrusted bytes.
- No Poseidon. Nothing uses Poseidon or Poseidon2. Upstream `p3-goldilocks` 0.8.0 pulls in
  `p3-poseidon1/2` unconditionally, so it is vendored with only those files removed. A test fails
  if `poseidon` shows up in `Cargo.lock`, and another checks the vendored copy against the
  upstream crate.
- Tests per constraint. Every constraint group in `STATEMENT.md` has a negative test that builds
  a cheat, proves it and checks that verification fails. Each group also has a test that turns
  it off (for a bus, both of its ends) and shows the same cheat then verifies, so the negative
  test fails for the right reason. `crates/wardens-circuit/tests/statement_coverage.rs` fails if any
  group lacks either.

## 12. Credentials (CSP)

`csp` is a credential service provider. It checks that a person may vote and hands out a
credential that binds the person's voter key and weight. It serves both
[eligibility modes](#51-census-and-csp-modes): the organizer can build a census from the
credentials it issued (one `(voter_id, weight)` entry each), or create a CSP-mode election whose
params carry the CSP key, so voters get credentials while the election runs and each ballot carries
its own. It is a library, not a service: you wrap it in your own HTTP layer, as
[`wardens-gate`](#127-gate) does for the voting app.

### 12.1 Credential format

A credential (`wardens_protocol::credential::Credential`) is an ML-DSA-65 signature, empty context
and no prehash, over `"vocdoni-wardens v1 csp-credential" || 0x00 || eid || voter_id || weight`
(the weight as 8 little-endian bytes, in `1..=2^32-1`). The CSP delivers it as 3,381 bytes:
`eid || voter_id || weight || signature`. A verifier checks it with the CSP public key and the
`eid` and `voter_id` it expects; in an election, the key is the one in the signed params, never a
local setting. No blind signatures are needed, because ballots are already hidden, but issuance is
not blind: the CSP maps identities to voter ids, and a voter key reused across elections links
them.

### 12.2 CSP ballots

In a CSP-mode ballot the voter checks its credential against the params, builds the package with
the credential's weight and puts the 3,309-byte signature in the envelope (`csp_sig`).
A ballot needs a proof for the credential's weight, so the voter checks the credential (`Credential::verify`), builds and proves the ballot at the returned
weight (`wardens_circuit::voter::build_ballot`) and sets `csp_sig`. Every checker rebuilds the
signed tuple from the package, so a credential for another election, voter or weight fails. The
hub keeps the signature with every logged and every quarantined package and serves it with the
batch, so `GET /batches/{n}/packages` alone is enough for an audit.

### 12.3 Issuance

Each person gets one credential per election. If they retry with the same voter key, they get a
credential for the same voter id and stored weight (the signature bytes may differ; any of them is
valid). A different voter key is refused (`AlreadyIssued`). There is no key recovery: a voter who
loses its key cannot vote again in that election, so the CSP must keep its issuance store durable
for the whole election. `Issuer::issue` takes a cap on each call, which the caller sets to the
election's `max_voters`: the store refuses a new identity once that many are bound (`CapReached`),
while a retry of a bound one still succeeds. The store does not remember the cap, so a caller that
passes none, or a larger one, gets no bound. With the cap set, a correctly configured CSP never
issues more credentials than can vote; the protocol does not rely on it, since the hub and wardens
enforce the voter cap, and a lost key strands its slot.

### 12.4 Conditions

Three conditions ship with the crate:

- `Allowlist`: a CSV of identifiers with optional weights. It does not authenticate anyone: pass it
  only an identifier your own layer has already verified (for example an SSO subject), or use it as
  the eligibility list of `EmailOtp`.
- `EmailOtp`: a one-time code sent by email.
- `Passwords`: a per-voter password.

For SSO, certificates or anything else, implement `Condition` yourself.

Their parameters:

- Identifiers are 1 to 320 bytes after trimming, with no control character or whitespace inside.
  `Allowlist` and `EmailOtp` lowercase them (ASCII); `Passwords` user names are case sensitive.
- `EmailOtp` (`OtpConfig::default`): 8-digit codes (`code_digits`, clamped to 6..=9), valid for
  10 minutes, at least 60 s between two sends to one address, at most 5 sends per address in a
  sliding window of 1 h, and 3 tries per code. Codes are drawn without modulo bias.
- `Passwords`: Argon2id hashes (crate defaults m = 19 MiB, t = 2, p = 1), passwords of at most
  1,024 bytes. A failed attempt makes the identity wait 1 s, doubling per failure up to 15 min; a
  success resets it, and an identity quiet for 15 min after its wait is forgiven. The proof
  (`PasswordProof`) carries a mandatory, non-empty caller source (an IP class), and the wait is
  kept per `(identity, source)`; a proof with an empty source is refused. Names
  that are not users share 4,096 buckets, and the map of known users holds 10,000 entries and
  drops the oldest when full.

The example trusts the identifier it is given. In a service that string must come from your own
authentication, never from the request body.

A custom condition is one `check` method. This one accepts a shared token:

```rust
use csp::{Condition, Denied, Grant, Identity};
use wardens_protocol::ElectionId;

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

### 12.5 CSP caveats

- `MemoryStore` is not durable. After a restart, the same person could get a second credential.
  Implement `IssuanceStore` on your database with a unique key on `(eid, identity_key)` and the
  count of an election's bindings checked in the same transaction.
- Use one condition per election, or conditions that return the same identity for the same person.
- The built-in limits are per address or per user only (send cooldown and cap, tries per code,
  password backoff). Add per-IP limits and a captcha in front of `send_code` and `issue`.
- `EmailOtp` answers alike for listed and unlisted addresses: an unlisted one gets a phantom entry
  (at most 10,000) with the same cooldown and caps, and no mail. What still tells them apart is
  the delivery itself, its latency and its errors. A send inside the cooldown keeps the pending
  code instead of replacing it, and a store failure after a match restores the code. With `M`
  listed addresses an attacker who sends to all of them gets about `M × sends × tries / 10^digits`
  codes right; for large lists keep 8 digits or more.
- When the 10,000 phantoms are full, a new unlisted address replaces the oldest phantom whose send
  window has lapsed and that holds no live code; with none, the send is answered
  `TooManyAttempts`, as a listed address at its cap is. Filling the table takes 10,000 live
  phantoms inside one send window, so an attacker that does can then tell a fresh unlisted address
  (`TooManyAttempts`) from a fresh listed one (a sent code): put a per-source limit in front of
  `send_code`.
- `EmailOtp` delays a known listed address but cannot be made to lock it out for good: about 20
  requests an hour keep a voter out (5 sends use the send budget, and 3 wrong `check` calls after
  each kill the code that reached the inbox), and 5 mails an hour reach the inbox. Limit requests
  per source in front of `send_code` and `check`, and use 8 or more digits.
- A password guesser delays a user, never locks it out, only within the guesser's own source: the
  backoff is per `(identity, source)` and the source is mandatory, so an attacker from another
  source cannot delay the user. An attacker that shares the user's source (the same IP class)
  can still hold the user out, by failing each time the wait lapses; the user then gets in only by
  winning the race at each expiry, and an identity quiet for 15 min after its wait is forgiven.
  Choose the source class with that in mind. The cost is the other side of the same key: `N`
  sources give an attacker `N` times the guess rate on one identity, bounded only by the Argon2
  cost, so keep a per-IP limit and a coarse per-identity ceiling in front.
- Names that are not users share 4,096 backoff buckets. An attacker who pushes them all to a long
  wait (about 45,000 attempts over 17 min) makes an unknown name answer `RateLimited` at once
  while a known, untouched name answers `BadProof`: the user enumeration the dummy hash prevents
  is possible then. The map of known users drops its oldest entry when full, so without a per-IP
  limit in front an attacker can reset a backoff with 10,000 requests.
- A verified election's ballot policy caps the weight (`max_weight`): a weight above it leaves that
  voter unable to vote (a census with one is refused at creation). `max_value` is the per-ballot
  maximum at that weight, and `max_value × N < p` for the voter cap `N`.
- Groups are census mode only ([Election groups](#54-election-groups)). A CSP that issues for a
  shard election MUST scope identities by the group id in its v4 description: scoped by election
  id, one person takes one credential per shard, so S votes.

### 12.6 Test vectors

Test vectors for other-language verifiers are in `crates/csp/tests/vectors/credential_v2.json`,
with a credential signed over a hash of the tuple that every verifier must refuse.

### 12.7 Gate

`wardens-gate` is a small service for the voting app, built on the `csp` library: it mails
invitation links for elections whose description says `access: email`, and issues CSP
credentials behind a proof-of-work challenge for `access: open`. It serves one hub (`--hub`),
reaches it over HTTP only and trusts it only as far as the checks below allow. Its routes answer
JSON; a refusal is `{error, message, retryAfter?}` with `Retry-After` where it applies, and CORS
is open to the `--cors-origin` origins only.

- `GET /config`: the hub (`--public-hub` if given, the URL browsers reach it by; else `--hub`), the CSP public key, whether mail is on, the caps. `GET /health`.
- `GET /challenge`: an ALTCHA challenge (`SHA-256(salt || number) = challenge`, the salt is
  `<32 hex>?expires=<unix seconds>&`; a salt of any other shape is refused, so no digit of the
  number can pass as part of the expiry; 5 minutes, `signature = HMAC-SHA-256(key, challenge)`, `number` up to
  `--challenge-max-number`, 50,000 by default). A solution is checked, then consumed by inserting
  its challenge in the store before any check that costs work; a consumed solution is not given
  back on a later refusal, and expired rows are pruned.
- `POST /csp/credential {electionId, voterId, solution}`: the solution; then the election, as
  the hub serves it, must derive its id from its organizer key and nonce, be `ready` and have CSP
  eligibility with the gate's key. The credential is `csp::Issuer::issue` with the voter id as
  the identity and weight 1, over a durable SQLite store, capped at 4 × `maxVoters` bindings per
  election (the hub caps logged voters at `maxVoters`; this cap only bounds the store). A voter id
  already bound gets a credential again. A new binding also counts against 60 per client address
  per hour, in the same transaction; a re-issue does not.
- `POST /mail/invitations {electionId, solution, invitations: [{email, seed}], signature}`, in
  order: body size, solution, `1 ≤ n ≤ 50`, the election as above with a census of at most 50
  (`census_too_large` before any census fetch), the organizer's signature over the invitations
  ([Election params and organizer requests](#44-election-params-and-organizer-requests)), a
  description that validates against the hub-served ballot policy, bound to the signed params
  (a policy that is missing or not the params' answers `hub_unavailable`), with
  `access: email`, addresses (one `@`, at most
  254 bytes, no control or whitespace character, ASCII-trimmed and lowercased) all distinct, and
  every seed's voter id in the census the hub serves, checked against the census root. Then each
  invitation, in request order: the per-election (50), per-address (2 per election), per-day (100,
  UTC) and per-month (1,000) counters are checked and incremented in one transaction, then the
  mail is sent; a counter is not given back when the provider fails. The answer is HTTP 200 with
  `{results: [{email, status: sent | limit | failed, error?}]}`.

The gate builds the link itself, `<--vote-url>/vote/<electionId>#<seed hex>`, and accepts no URL
or free text. The subject is `You are invited to vote`, followed by `: <title>` when the title is quotable, and the
body is a fixed template that quotes the title only
when it holds no `://`, no `www.` and no `.` before a letter (else it says "an election"), also
says when voting closes (the params' `end`, UTC), and ends with why the mail came and the `MAIL_ABUSE_CONTACT`. Mail goes through Resend
(`RESEND_API_KEY` and `MAIL_FROM`, a `text` part only, so click tracking rewrites no link) or, for
tests, `--mail-outbox <dir>` (one file per mail, a warning at start; refused without `--dev`); the
two exclude each other,
and with neither `/config.mail` is false and invitations answer `mail_disabled`. Seeds are held
in memory only; the store keeps a hash (SHA-256 of the lowercased address) of each invited
address, not the address, until the election's data is deleted ([Retention](#137-retention)). The gate never logs a request body, a seed or a link.

Every route but `/health` takes a token of the client's bucket (`--burst`, `--per-minute`); bodies are capped
at 64 KiB. The client is the socket peer, or with `--client-ip-header <name>` that header's last
value, and the gate must then be reachable only through the proxy that sets it; an IPv6 client is
its /64. Every counter is read and written in the transaction that allows the action, so a store
failure refuses the request (`store_unavailable`). The CSP seed, the HMAC key and the store live
in `--data-dir`: losing `csp.seed` ends every running open election, whose params pin the old key,
so it is backed up.

What it leaves open: the challenge slows automation and identifies nobody, so one person can take
many open-mode credentials from many addresses, and a script can take every one of the
`maxVoters` places; in e-mail mode the organizer's browser, the gate (in memory) and the mail
provider (which keeps sent mail) see every voter's key and can cast or replace that voter's
ballot, though none can read one; and on a hub that creates elections for any organizer, anyone
can send the template, with a title of their choice, to addresses of their own census up to the
caps.

## 13. Operation

### 13.1 Registry and trusted list

The hub reads a registry file and each warden reads a trusted list. Both use the same format: one
warden per line, `<SLH-DSA public key hex> <display name>`. They are separate files on purpose.
The registry only tells the hub which wardens may connect. The trusted list is the trust anchor
for wardens and SDK clients.

### 13.2 Signals, timeouts and versions

The hub and the warden stop gracefully on SIGINT or SIGTERM. While the hub stops, requests get 503
`Unavailable` with `Retry-After: 1`, which the SDK retries. The hub listens before it opens
hub.db: until its store is open, migrated and swept and its elections are resumed,
`GET /v1/health` answers 200 with `{"status":"starting"|"migrating","step":...,"secs":...}`,
plus `done` and `total` rows where the step knows them (the schema DDL does not, moving envelopes
into bodies does), and every other route, a warden's session included, answers the same 503
`Unavailable`, which wardens retry like any refused session. Each route keeps the CORS policy
it has once ready: the read or the write origins, none for the session. A ready hub answers
`{"status":"ok"}`. Meanwhile the hub logs the step at `info` every 10 s with its rows done, rate
and time left. A start-up that fails stops listening, waits at most 5 s for open requests and
exits non-zero with its own error, its data directory unlocked. The hub's timeouts are flags:
`--ack-timeout-secs`, `--ceremony-timeout-secs`, `--report-timeout-secs`, `--tally-deadline-secs` and
`--partial-grace-secs`, with the close
timers of [Binaries and the ballot policy](#133-binaries-and-the-ballot-policy). The ingest queue has `--max-batch`, `--batch-fill`,
`--batch-linger-ms`, `--batch-interval-ms`, `--close-drain-secs`, `--close-guard-secs`, `--close-guard-floor`,
`--admission-wait-ms`, `--max-queued-ballots`,
`--max-queued-bytes`, `--max-queue-bytes-total`, `--max-queued-per-voter`, `--voter-burst` and `--voter-refill-secs` ([Ingest
queue](#65-ingest-queue)); `--max-queued-batches`, `--batch-queue-wait-ms` and
`--max-batch-waiters` are accepted and ignored with a warning, for one release. Protocol 14
fixes the body announcements' bounds (`wardens_protocol::wire`): the hub announces at most
`ANNOUNCE_WINDOW` (16,384, four times `MAX_BATCH_PACKAGES`) unlogged rows per election, at most
1,024 items per `EnvelopesAvailable` (`MAX_ANNOUNCE_ITEMS`) and a warden reports at most 1,024
digests per `EnvelopesChecked` (`MAX_CHECKED_ITEMS`), each side at most 4 of them per second and
election (`MAX_PUSHES_PER_SEC`); a warden fetches an offer's missing bodies for at most
`OFFER_FETCH_WAIT` (20 s, below the 30 s `ack_timeout`), and sends its fetch token in the
`wardens-fetch` header (`FETCH_TOKEN_HEADER`). `--heavy-reads` sizes the seats of large reads, and `--cors-origin`
and `--cors-write-origin` allow browser origins ([Explorer API](#135-explorer-api)). Who may create
elections is a flag too: `--organizers <file>` (one hex ML-DSA-65 public key per line, `#`
comments) or, for development and tests only, `--allow-any-organizer`; the two exclude each other,
and without either the hub refuses every creation. `--max-live-elections-per-organizer` (16) and
`--max-live-elections` (1,000) cap the elections not yet finished or failed. Elections are created
through `wardens-sdk` or the TypeScript SDK; the only CLI, `wardens-cli`, verifies
([Command-line verifier](#136-command-line-verifier-and-docker-test-network)).

Both databases carry a schema version (`PRAGMA user_version`: 24 for the hub, 18 for a warden),
and a binary refuses any other version and leaves the file as it is. The warden migrates a
version 14 to 16 file on open, in the transaction that reads the version, by adding the
`elections` column `purged` (version 15), the table `package_bodies`, the `packages` column
`body_id` and its index (version 16; stored packages keep their bytes in `package_blobs`) and the
table `election_policies` (version 17). Before any change, in that transaction, it refuses to
start, naming the first such election and their count, while the file holds an election that is
not finished (its last hub state not terminal and its seed kept) or one without `FLAG_VERIFIED`,
finished ones included: finish them with the previous build or wipe the data directory. Finished
verified elections migrate with no stored policy. A warden's database is never replaced by a new
one while it serves a live election. The hub refuses the same way, in the transaction that reads
the version and before any change: a file holding an election that is not terminal, or one
without `FLAG_VERIFIED`, terminal ones included, stops the start, naming the first such election
and their count. Terminal verified elections migrate with no stored policy, so their policy route
answers 404. `warden check-upgrade --data-dir <dir>` prints what a start
would do, the same refusal included, without changing the file. To go back, stop the warden and
run `warden downgrade-schema --data-dir <dir> [VERSION]` (one version back by default): 17 does
not go back (the command refuses: its elections are verified-only, which no earlier build
serves; wipe the data directory to run one); 16 to 15 moves the bodies back to `package_blobs`,
64 MiB a transaction, then drops what 16 added; 15 to 14, one transaction, drops `purged`, and the
previous release opens the file; a purged election is purged again, at once, after the next
upgrade. A running hub or warden
holds an exclusive lock on `<data-dir>/lock`; `--vacuum`, `--downgrade-schema`, `warden vacuum`
and `warden downgrade-schema` refuse while it is held, and so does a second process on the same
directory. The hub's versions 16 to 21 are migrated on open, in the
transaction that reads the version. From 16 they add the tables `election_metadata`,
`election_events`, `election_wardens` and `warden_seen` and the index `log_packages(election_id,
cast_at)` and fill `election_wardens` from each stored election's params (version 17); from 17
they add the tables `ingest_queue` and `ingest_refused` with their indexes and triggers and the
`elections` columns `next_seq`, `queue_head`, `queued_rows` and `queued_bytes` (version 18); from
18 they add the `elections` column `purged_at` and replace the `no_delete` triggers of
`quarantine`, `complaints`, `readys`, `ready_entries` and `rejected_partials` with ones that allow
deleting the rows of a terminal election, except a complaint a frozen Ready lists (version 19);
from 19 they add `ballot_bodies` with its triggers, the `elections` columns `body_rows` and
`body_bytes`, the columns `body_id`, `head` and `pkg_len` of `log_packages` and `quarantine` with
an index on each `body_id`, recreate `quarantine_final`, and rename the queue
`ingest_queue_v19` and create the new `ingest_queue`, and rename `cts` `cts_v19` and create the
new `cts` (version 20). Then, before `open` returns, the old queue's rows (those of an election
in its close drain too) and the inline held packages move into bodies with their ciphertexts, then the ciphertexts of logged packages move
to `cts` without a body, at most 64 MiB a transaction with `secure_delete` on (the old copies are
zeroed), a WAL checkpoint and a progress line after each; a cut upgrade goes on at the
next start, and an upgrade with envelopes to move is refused, the file unchanged, with less than
2 GiB plus 64 MiB free. `wardens-hub --data-dir <dir> --check-upgrade` prints what a start would
do, the same refusal included (the version, the queued and held envelopes and bytes to move, the free space and what is
needed) without changing the file, and exits non-zero if the start would refuse it. Run it
before a rollout; a long migration keeps the health route up (`migrating`), so a deploy whose
health check accepts any 200 does not stop the hub half way. Logged packages stay inline. No other table changes, and a failure leaves
the file as it was. From 21 the migration drops `exclusion_reports` and creates
`election_policies` (version 22). Before any change, in the transaction that reads the version
(and once read-only before any pragma, so the file stays byte for byte as it was), the hub
refuses to start, naming the first such election and their count, while the file holds an
election that is not terminal or one without `FLAG_VERIFIED`, terminal ones included: finish them
with the previous build or wipe the data directory. Terminal verified elections migrate with no
stored policy (their policy route answers 404). `--check-upgrade` reports the same refusal. From
22 the hub moves every body into its file and re-encodes the stored freezes without `proofs_root`
(version 23, [Ingest queue](#65-ingest-queue) "Rollback"). From 23 it adds `cts_keys`, with an empty
key for each live election, and changes the trigger that deletes ciphertexts at the terminal state
(version 24): live elections do not stop this step, and keep their ciphertexts as stored until they
end.
Proof suites roll out the same way: a hub or warden refuses to start, at the current schema
too and with the file unchanged, while it holds a live election (for a warden, one not finished
with its seed kept) whose stored policy names a legacy suite (`LEGACY_PROOF_SUITES`), naming the
first such election, its suite and their count. Its complaints would be proved and accepted at
the current complaint version while its auditors take only the one its suite names, so close and
tally every such election with the
previous build before upgrading; `wardens-hub --check-upgrade` and `warden check-upgrade` report
the same refusal (the hub's exits non-zero). An older file is refused for any live election
first (hub 16 to 22, warden 14 to 17), so the suite is read only from hub schema 23 on and at the
warden's current schema. An
older binary refuses a newer file; `--downgrade-schema 23` takes a 24 file back to 23 while no live
election created at 24 holds a ciphertext, `--downgrade-schema 22` takes a 23 file back to 22 while no
election was created at 23, and 22 does not go back (`--downgrade-schema 21` refuses);
`wardens-hub --data-dir <dir>
--downgrade-schema 20` takes a version 21 file back to 20 while it holds no group object,
`--downgrade-schema 19` a version 20 file back to 19 ([Ingest queue](#65-ingest-queue)),
`--downgrade-schema 18` a version 19 file to 18 (what a purge deleted stays deleted), and
`--downgrade-schema 17` an 18 file to 17, each refusing any other version, the last refused while
any envelope is queued. No backup is
restored for it ([Secrets and backups](#154-secrets-and-backups)). A new hub database uses 16 KiB
pages, and the hub truncates its WAL back to 256 MiB after a checkpoint (`journal_size_limit`). The protocol version (14), the params version (5), the package version
(8) and the envelope version (2) are checked the same way: a session, an election or a package of
another version is refused. A warden MUST NOT be replaced while an election it
serves is live.

### 13.3 Binaries and the ballot policy

`crates/wardens-daemons` builds the two production binaries, `wardens-hub` and `warden` (flags,
files and signals: [Registry and trusted list](#131-registry-and-trusted-list) and [Signals,
timeouts and versions](#132-signals-timeouts-and-versions)), with the ballot STARK and the complaint
proof always injected. There are no other hub or warden binaries.

| Binary | Injected | Flags beyond the common ones |
|---|---|---|
| `wardens-hub` | `StarkValidator` for every election, `WardensComplaintVerifier` | `--max-quarantine`, `--max-parked`, `--max-held-bytes`, `--max-held-per-warden`, `--max-unproven-nacks`, `--silent-batches`, `--max-rejected-per-voter` and the timers `--ready-deadline-secs`, `--quarantine-timeout-secs`, `--nack-grace-secs`, `--reconnect-grace-secs`, `--progress-stall-secs` |
| `warden` | its own `StarkValidator`, `WardensComplaintProver`, `WardensComplaintVerifier` | `run`: `--proving-slots`, `--progress-interval-secs`; `policy --data-dir D --election ID` prints the stored policy of an election and what it commits to, its ballot rules digest included |

Build them on their own, so no test-only feature of the wardens crates is unified in:

```sh
cargo build --release --locked -p wardens-daemons --features parallel
```

**The policy travels with the election.** The ballot policy carries the ballot mode, the weight
bound and the election params: `wardens_ballot::params::StarkElectionParams::new(params, mode,
max_weight)`, encoded with `policy.encode()` (the bytes voters give the WASM prover), at most
`MAX_POLICY_LEN` = 8,192 bytes. The organizer puts `ballot_rules` into the params ([Ballot
rules](#86-ballot-rules)), checks the census with `policy.check_census(&census)` and sends the
policy with the election: `CreateElection` is `{params, census, organizer_sig, policy}`, `policy`
last, so the hub reads the params off the front of the body. `POST /v1/elections` requires the
`wardens-protocol` header like `POST /batches`, so an old client is refused `ProtocolVersion` before
its body is read. The policy has no signature: `ballot_rules` in the signed params binds every
rule, `max_weight`, the packing and the lattice profile, so for given signed params exactly one
policy passes.

The hub handles `CreateElection` in this order, each step refusing before the next: the
allowlist on the leading params; the body decode, with a policy over 8,192 bytes refused
`BadRequest`; `params.validate`; an existing election id; the committee connected; the organizer
signature; only then the strict `StarkElectionParams::decode` of the policy (its params'
`ballot_rules` being the digest of its rules), the policy's wardens params equal to the signed
params, the election id (`compute_election_id` of the params), the census checks
(`check_creation_census`, and `policy.check_census` in census mode) and
`validator.register(&policy)`. It stores the election and the policy bytes in one transaction
(table `election_policies`, write-once, primary key the election id); if the insert fails and no
row for the election exists, it unregisters the policy. A worker that reaches a terminal state
unregisters its election. On start the hub registers the policy of every non-terminal election
before it serves a route or a session; a policy that fails to register is logged at `error` and
that election refuses every ballot (`InvalidProof`), while the hub still starts. The policy route
(`GET /v1/elections/{id}/policy`) serves the stored bytes in every state, terminal included, and
answers 404 for an election with no stored policy. `election_policies` is audit core: retention
never purges it ([Retention](#137-retention)).

A warden gets the policy over HTTP from that route (`HubApi::policy`, the response capped at 8,192
bytes), as it gets the census, at the key ceremony and before it keys the election (steps in [Eligibility and election setup
order](#87-eligibility-and-election-setup-order)). It checks it against the
signed params, stores the bytes with the election and registers them with its validator; it never
replaces a registered policy and, once an election is stored, never fetches one for it. A hub that
lies about the policy gets no key: the signed `ballot_rules` would not match. Nothing is copied by
hand: there are no policy directories.

A warden keys every well-formed election its hub forwards: the hub's organizer allowlist
([Limits](#155-limits)) is the only admission control, and a warden does not inspect policies by
hand. The hub creates, and a warden keys, only an election whose policy is registered, whose signed
params are the policy's and whose params carry `FLAG_VERIFIED`; anything else gets `InvalidParams`
or `BadRequest` before any key exists, and a policy over the voter's prover budget gets
`ProverBudget` ([Ballot policy](#74-ballot-policy)). Fail-closed: the hub admits no ballot of an
election without a registered policy (`InvalidProof`), and a warden acks no batch without one.
`warden policy --data-dir D --election ID` prints the election id, the ballot rules digest (to
compare with the signed params), the policy digest, the organizer key digest, the committee shape,
the mode and the weight bound.

Elections are created, voted and verified through `wardens-sdk` as in
`crates/wardens-daemons/tests/smoke.rs`, which starts the hub and three wardens from these entry points
(parsed from command lines) and runs one verified election with a bad-ciphertext voter rejected
at admission. A warden's complaint proofs, of every election it serves, share one budget of
`--proving-slots` (default: one per core while each gets 1.25 GiB free); a complaint proof takes one
slot (about 1.15 GB). A warden proves only `0xC6` complaints: one with a live `0xB7 0xC7` election,
whose `0xC7` proofs need about 2.2 GB, refuses to start ([13.2](#132-signals-timeouts-and-versions)). Set `tally_deadline` from the
residual bound under [Proven complaints](#10-proven-complaints).

### 13.4 Sizing under load

- The hub measures its ingest (`GET /explorer/v1/metrics`). Per batch: the milliseconds from its
  formation to the offer encoded, to the offer handed to every member's session, to the first
  ack, to the q-th ack and to the commit, and its ack count. Per committee member and offer: the
  bytes, the time the offer waited in the member's session queue before its first byte was written
  and the time writing it, and the member's acks. A slow hub link shows as writing time for every
  member; one slow session as queue time for one member only. The hub's single writer: over the
  last 1,024 enqueue group commits and the last 1,024 batch commits, how many and the median, p99
  and maximum of the milliseconds each transaction held the writer (`enqueue_hold_ms`,
  `commit_hold_ms`), the ballot bodies stored and their bytes, and the bodies found damaged since
  start-up (`body_corrupt_total`), and the WAL checkpoints of the checkpoint task, its `RESTART`s
  and those the writer forced ([Ingest queue](#65-ingest-queue)). Each batch is logged at `debug`, and the totals
  of each minute at `info`, the writer holds with them. Since start-up it also counts its `Busy`
  answers by cause (`busy`: the body budget, admission seats, the close-time cap, the election's
  queue, the hub's queue, low disk, a cap passed in the enqueue transaction, the complaint and Ready answer
  budget, large-read seats; body reads count below), and the warden responses (acks, NACKs and
  the rest) dropped because their election's worker queue (1,024 commands) was full
  (`responses_dropped`, with a `warn` at most every 10 s). Each minute that held the writing
  connection for 1 s or more, it logs the eight kinds of jobs that held it longest (named by the
  function they are written in): jobs, time waited for the connection and held, and their parts
  (`phases_ms`): `commit`, every commit of the kind (the pages still in the cache written to the WAL, and its fsync), and for an enqueue `rows`,
  with the CPU time in it (`rows_cpu`). Beside them, what the jobs' threads used while they held it: CPU time
  (`cpu_ms`), time ready to run but without a CPU (`runqueue_ms`), I/O calls and bytes (`read_calls`,
  `read_kib`, `write_calls`, `write_kib`), bytes fetched from a device (`device_read_kib`) and bytes made
  dirty in the page cache (`dirtied_kib`; when a device gets them does not show). Hold less CPU, run-queue and
  commit time is time waited for I/O or a lock. The figures of `/proc/thread-self/io` and `schedstat` are left
  out where the system does not give them. A dropped ack costs its offer a
  timeout, a dropped NACK goes unseen.
- Body reads (`GET /bodies/{body_hash}`, [Body route](#body-route)) take no database reader and no
  heavy-read seat. A committee member's fetch token holds at most 16 seats per election, ν × 16 per
  election in all; every other read, and a member's beyond 16, shares `--body-reads` seats (default
  8) and, while an election on the hub is between its `start` and the end of its close drain and
  custody wants the link (ballots queued or in custody, or a member read a body in the last 5 s), a
  hub-wide `--body-read-rate` (default 16 MiB/s); the rest of the time `--body-read-rate-idle`
  (default unlimited). Over a limit the answer is 503 with `Retry-After`, counted in
  `body_reads_rejected_total{pool}`, and served bytes in `egress_bytes{member}` and
  `egress_public_bytes`. A body response keeps its seat as a heavy response does (below): until
  it is written, its client goes away, or `heavy_write_timeout` plus its size at
  `heavy_write_rate` passes, so a reader that stops reading frees its seat at that deadline.
- A warden spends about 120 ms of one core signing each custody ack (SLH-DSA-SHA2-128s), whatever
  the batch size, and one more signature for each complaint upload and progress report. One warden acks at most about `cores / 0.12` batches per second across all its
  elections, so use large batches (256 or more) and give each warden its own machine.
- Within one election the hub keeps one batch in custody at a time, so one election moves at most
  about one batch per ack round trip. It forms each batch from its ingest queue as large as the
  caps allow ([Ingest queue](#65-ingest-queue)), whatever the clients send, so lone voters share
  custody rounds.
- A submission is answered once its envelopes are checked and stored, not once they are logged; a
  full queue answers 503 `Busy` with a randomized `Retry-After`, which the SDK's `RetryPolicy`
  honours. The enqueue writer commits the envelopes of many requests in one transaction; the
  election workers' commits and it take turns on the hub's one database writer. The workers' reads
  of their election's state do not: they have 4 read-only connections of their own, which no HTTP
  request can take, and each read is one snapshot, but for those that also read body files (a window of
  held packages, the packages of a NACK): there each statement is its own, so no snapshot stays open
  while a file is read; only the election's worker changes those rows. A worker awaits each of its writes, so its next
  read sees them. One read stays behind the writer: before the close finds the queue empty, since
  an enqueue begun before `end` may still be committing. A worker read holds the WAL
  from starting over for as long as its rows take to read (the longest: the whole log, once at the close)
  and never the writer. Nothing bounds the WAL while reads, the workers' or the HTTP routes', always
  overlap.
- The hub and the wardens SHOULD run with `MALLOC_ARENA_MAX=2`: under constant load glibc's per-thread
  arenas grow the hub's memory.
- One warden down at close adds up to `report_timeout` (30 s) before the hub freezes the
  exclusion set with r Ready messages.
- `report_timeout` MUST exceed the time the slowest healthy warden needs to report, or every close
  freezes with only the r fastest Ready messages and spends the ν − r margin of the tally. A warden that
  must open its packages at the close (one that was down) needs about 0.73 ms per package and core
  ([Lattice code](#142-lattice-code)), so for 10^5 or more packages per warden raise
  `--report-timeout-secs` above 30 s.

The end-to-end tests cover restarts at small scale. A graceful hub restart costs a client using
the SDK a few retries.

Known scaling limits, not addressed yet: the per-batch SLH-DSA ack (a faster ack key or hub-side
coalescing of small batches would raise it), one SQLite writer per process with fsync under its
lock (the hub reads through 8 more read-only WAL connections; a warden has one connection), and no
metrics endpoint.

### 13.5 Explorer API

The hub serves a public, read-only JSON API under `/explorer/v1`, separate from the protocol API
under `/v1`. It exists for browsers and other tools that list and read elections. Every figure in it is the hub's statement: it is not evidence, and
a client that needs evidence verifies ([§15.6](#156-limits-of-the-proofs-and-the-binaries),
[`wardens-cli verify`](#136-command-line-verifier-and-docker-test-network)). The OpenAPI 3.1
document is served at `/explorer/v1/openapi.json` and committed as `apps/explorer/openapi.json`;
a hub test fails when the two differ and when a route is missing from it.

#### Routes

| Route | Returns |
|---|---|
| `/info` | Protocol, envelope and hub schema versions, whether this hub runs verified elections, the warden count and how many are connected, the election count per state |
| `/elections?page&limit&state&organizer&warden` | Summaries, newest first: id, state, `start`, `end`, ν, θ, q, fields, `maxValue`, eligibility, verified flag, organizer key, batch, ballot and voter counts, and `title`. `state` is `key_ceremony`, `ready`, `closing`, `tallying`, `finished` or `failed`; `warden` keeps the elections whose committee holds that warden id |
| `/elections/{electionId}` | The summary plus the params (every field, and the canonical `paramsHex`), the failure kind, the committee, the key set digest, the log and manifest heads, the quarantined, excluded and complaint counts, the ingest queue's row count (`queuedCount`) and the age of its oldest row (`oldestQueuedAgeMs`), the `timeline`, and `pruned`: true once the election's purge ran, when the quarantined and complaint counts read what is kept, not what happened ([Retention](#137-retention)), and `group`: the group its shard description (`v: 4`) claims (`groupId`, `shard`, `shards`, `attempt`), the digest of the manifest this hub stored for it and `published`, or `null`, and `proofSuite`: the suite of the stored policy in hex (`suite`) and whether it is an earlier one (`legacy`), or `null` when the hub holds no policy it can read |
| `/elections/{electionId}/metadata` | The stored description document byte for byte, `application/json` ([Election metadata](#45-election-metadata)); 4046 without one |
| `/elections/{electionId}/activity?buckets` | `{from, to, bucketSeconds, counts}`: logged packages, revotes included, per equal bucket of `[start, min(now, end + CLOCK_SKEW)]` by the `cast_at` each voter signed; `buckets` is 1 to 96 (default 48), `from` and `to` unix seconds, bucket `i` starts at `from + i·bucketSeconds` |
| `/elections/{electionId}/batches?page&limit` | Log entries: number, previous head, `dB`, `k`, head, signer count |
| `/elections/{electionId}/batches/{batchNo}` | One entry with the indices of the wardens that signed its certificate |
| `/elections/{electionId}/batches/{batchNo}/ballots?page&limit` | The batch's packages by position: digest, voter id, `castAt`, stored size, `superseded`, `excluded`, `counted` |
| `/elections/{electionId}/ballots/{pkgDigest}` | `status` `logged`, `quarantined`, `rejected`, `queued`, `refused` or `unknown` (an unknown digest in a known election is a 200; in a purged one, `unknown` is every package the log does not hold). A logged package adds its place, voter, header fields and the per-warden `cd_i` digests; a rejected one adds the rejecting warden and the digest of its complaint proof, never the proof; a queued one adds `position` (at most this many queued before it) and `since`, a refused one its `reason` and `at`, nothing of the queued row ([Ingest queue](#65-ingest-queue)) |
| `/groups/{groupId}` | Every manifest and amendment this hub holds for the group, as signed (`manifestHex`, `signatureHex`), with each manifest's digest, window, rule, roll size and shards (index, election id, census root and size, params digest, URLs, and the state of each election this hub holds); 4048 when it holds none. Hub-reported: a reader checks the signatures and the pinned digest ([Election groups](#54-election-groups)) |
| `/elections/{electionId}/result` | State, tally, consistency, each partial's index and sums, the counted-set and exclusion digests, `countedCount` (distinct voters minus those whose final package is excluded, once the exclusion set exists), and the freeze data, with its `proofsRoot` (`null` for a freeze made before protocol 14) |
| `/elections/{electionId}/exclusions?page&limit` | The excluded package digests |
| `/elections/{electionId}/complaints?page&limit` | Complaints about logged packages: index, package and proof digests, kind (`seed` or `malformed`) and whether the package is `excluded` |
| `/wardens?page&limit` | The registry: id, SLH-DSA key, name, `connected`, `electionCount` (committees it is on), `connectedSince` (the open session's start) and `lastSeen` (when the hub last recorded this warden: now while connected, else the end of its last session, or its start if the hub stopped uncleanly; `null` if never seen). Informational; never a trust anchor |
| `/wardens/{wardenId}` | One registered warden as in the list; 4045 for an id not in the registry |
| `/search?q=` | `q` is an election id or `<electionId>/<pkgDigest>`; the hits are `{type, electionId, pkgDigest?}` |
| `/metrics` | Ingest metrics of this hub since it started, from memory ([Sizing under load](#134-sizing-under-load)): the last 64 batches' phase times, each committee member's totals and last 64 custody offers, the last minute's totals, the writer's hold times with the ballot bodies stored (counted in the database), the `Busy` answers by cause and the warden responses dropped on a full worker queue |

The API never serves a package, a proof, a complaint or a delivery ciphertext whole. A ballot's
header and each `cd_i` are read out of the stored package by byte range, and the `cts` table is
not readable by the API at all ([Reads](#reads)).

`superseded` is true when another logged package of the same voter ranks higher in the
[ballot order](#64-ballot-order). `excluded` is `null` until an exclusion set or a freeze exists,
and `counted` is `null` until the election is finished; it is true for a package that is final for
its voter and not excluded. These flags are what the hub computes, not a verified result.

#### Body route

`GET /v1/elections/{id}/bodies/{body_hash}` serves a ballot body (envelope, then proof) by its
address from the hub's body store alone, plus the worker handles' committee and window, never the
database. 200 carries the bytes with `Content-Length` (206 a range of them, below); 410 means the proof was purged; 404 a body
the hub does not hold, also one it deleted at once (a refused, dropped or rejected envelope); 400 a
malformed id or hash; 503 with `Retry-After` is a seat or rate limit ([Sizing under
load](#134-sizing-under-load)). `Cache-Control` is `public, max-age=3600` while the body is not
logged yet, `public, max-age=31536000, immutable` once it is, and `no-store` on every 4xx and 5xx.
The hub keeps the unlogged hashes in memory and looks before and after it reads the file, so a body
refused during the read, or logged a moment ago, carries the short header. The route holds no ciphertext (a body is the envelope and its proof) and has no
listing.

The route honours one byte range (`Range: bytes=a-b`, `bytes=a-` or `bytes=-n`), so a reader that
holds a body's envelope reads only its proof. 206 carries the slice with `Content-Range: bytes
a-b/len` and the same `Cache-Control` as the whole body; a range with no byte in the body is 416
with `Content-Range: bytes */len` and an empty body. Several ranges, a malformed header, a repeated
`Range` or any `If-Range` (the route names no validator) answer the whole body with 200. Every 200,
206 and 416 carries `Accept-Ranges: bytes`. The slice is read with a seek, the rate and egress
counts and the write deadline take its length, the seats are the same, and the address still names
the whole body, so a reader hashes the body it rebuilds.

#### Conventions

- Ids, digests and bytes are lowercase hex without `0x`. Inputs accept an optional `0x` and either case.
- A protocol u64 that is not a count, size, index or version is a canonical decimal string (no
  sign, exponent or leading zero): `maxValue`, weights, tallies, sums and policy bounds. Counts
  and sizes are JSON numbers below 2^53. A JSON number would lose precision above 2^53, so a
  client MUST read the strings as integers.
- The signed `start`, `end` and `castAt` are RFC 3339 UTC strings with second precision. The
  hub's own times are unix milliseconds, unsigned and only as good as the hub's clock: the
  `timeline` steps (`created`, `closing` and `tallying` from the election row, `ready` and the
  `finished` or `failed` end from `election_events`, written by the statement that changes the
  state, so absent for changes made before schema 17) and the warden session times. The election
  list is ordered by `created_at`. `title` is the hub's reading of a stored description (a plain
  string of at most 120 characters, else `null`): a reader checks the document against the params
  before it trusts a label ([Election metadata](#45-election-metadata)).
- Keys are camelCase.
- Input is strict. An unknown, repeated or empty parameter, a sign, whitespace, an exponent, an
  overflow, a malformed hex string or a bad `%XX` escape is a 400; nothing is coerced, and `+`
  stays `+`.
- Errors are `{"error": "<message>", "code": <number>}` with the status the code's first three
  digits name. Every response under the prefix has this shape, extractor rejections, unknown
  routes and wrong methods included. A code is never reused.

| Code | Status | Meaning |
|---|---|---|
| 4000 | 400 | A bad parameter value |
| 4001 | 400 | An unknown or repeated parameter |
| 4002 | 400 | Malformed hex |
| 4040 | 404 | Election not found |
| 4041 | 404 | Batch not found |
| 4043 | 404 | Page past the last one |
| 4044 | 404 | No such explorer route |
| 4045 | 404 | Warden not in the registry |
| 4046 | 404 | The election has no description |
| 4050 | 405 | The explorer serves `GET` only |
| 5000 | 500 | Internal error, without detail; also a response over 1 MiB |
| 5030 | 503 | Busy; `Retry-After: 1` |
| 5031 | 503 | The query exceeds the work budget; not retryable, no `Retry-After` |

#### Pagination

`page` is a 0-based u32 (default 0) and `limit` is 1 to 100 (default 20). A list answers
`{"<items>": [...], "pagination": {"totalItems", "previousPage", "currentPage", "nextPage",
"lastPage"}}`; `previousPage` and `nextPage` are `null` at the ends, `lastPage` is 0-based, and
an empty list has `lastPage` 0. A page past `lastPage` is 404 code 4043. Pages are live, not
snapshots: a new election shifts the election list. Batches and ballots page by key range
(`batch_no` and `position` are contiguous from 0), never by OFFSET. A handler reads its page and
`totalItems` in one read transaction.

#### Reads

The explorer has two read-only SQLite connections of its own, apart from the four of the protocol
API. Their authorizer allows only what a `SELECT` needs and denies any read of the `cts` and `cts_keys` tables,
`count(*)` included, so no query written for the explorer can return a delivery ciphertext. A
progress handler counts SQLite VM steps for each request and interrupts one that passes the
budget (`HubConfig::explorer_work_budget`, 20,000,000 steps); the answer is 503 code 5031, not
500, with no `Retry-After`: the same query would pass the budget again. At most 2 requests run
at once and up to 16 wait, each for at most 2 s, then get 503 code 5030 with `Retry-After: 1`.
Bodies over 1 MiB are not sent (500, code 5000); a page of 100 items stays far below that. The
SDK retries a 5030 after its `Retry-After`, never a 5031.

#### Metadata route

`POST /v1/elections/{id}/metadata` stores an election's description; `GET` returns it, and 404
`NotFound` without one. The body is at most 32 KiB, read from the control budget within 10 s, and
the hub checks, cheapest first: the id (400 `BadRequest`), that the election exists (404
`NotFound`), the size (413 `BodyTooLarge`), that `H("election-metadata", body)` is the params'
`organizer_nonce` (409 `Conflict`, detail `metadata_mismatch`) and that the body is a UTF-8 JSON
object (400 `BadRequest`); then, in one write transaction, it stores the bytes or compares them
with the stored ones: the same bytes answer 200 again, other bytes 409 `Conflict` with detail
`metadata_exists`. There is no other authorization: only the nonce's preimage passes, and the
organizer signed the nonce. The hub does not apply the document rules; readers do.

#### Policy route

`GET /v1/elections/{id}/policy` is a protocol route, served with the other reads. It returns the
policy the hub stored with the election, `StarkElectionParams::encode()`, as
`application/octet-stream` of at most `MAX_POLICY_LEN` (8,192) bytes. It answers 404 for an
election with no stored policy (a terminal election migrated from before the policy table); every other election gets 200 in
every state, terminal included. The bytes are untrusted: a client binds them to the authenticated
params through `ballot_rules` before it uses them ([Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)).

#### CORS

The hub builds two routers. The read router holds the `GET`s of `/v1` except the session route,
all of `/explorer/v1` and its JSON 404 and 405 answers. The write router holds the `POST`s and the
warden WebSocket.

- `--cors-origin <origin|*>`, repeatable, enables CORS on the read router: methods `GET`, `HEAD`
  and `OPTIONS`, request header `Range`, no credentials, `Retry-After`, `Content-Range` and
  `Accept-Ranges` exposed, a preflight cached for 600 s. Error responses carry the headers too.
- `--cors-write-origin <origin|*>`, repeatable, does the same for the `POST`s of `/v1`, the
  metadata upload included: methods
  `POST` and `OPTIONS`, header `content-type`. The WebSocket upgrade never carries CORS headers.
- Each value is `*` alone or a bare `http(s)://host[:port]` with no path and no trailing `/`.
  Anything else, or `*` mixed with an origin, makes the hub refuse to start. Without a flag the
  hub sends no CORS headers.

CORS decides which pages may read a response; it is not access control, since any other client
can send the same request. Writes are authorized by the signatures in their bodies and the
session by its handshake, and the hub has no cookies and no ambient authority, so CORS on the
`POST`s gives a page nothing a script could not already do. 

### 13.6 Command-line verifier and Docker test network

`wardens-cli` (crate `wardens-cli`) checks an election or a receipt natively with the same code as
the browser verifier (`wardens-sdk-wasm`):

```text
wardens-cli verify election --hub URL --trusted FILE --election ID [--no-proofs]
wardens-cli verify receipt  --hub URL --trusted FILE (--receipt FILE | --code CODE)
wardens-cli verify group    --hub URL --group ID --manifest-digest HEX --trusted FILE [--no-proofs]
                            [--parallel N] [--observations FILE] [--dev]
wardens-cli watch group     --hub URL --group ID --manifest-digest HEX [--interval S] [--dev]
```

`--trusted` is the trusted list of [Registry and trusted list](#131-registry-and-trusted-list).
`verify election` and `verify group` check every ballot proof by default, against the policy the hub
serves for the election (checked against the signed params first); `--no-proofs` skips that, and
the report says plainly that ballot proofs were not checked. An election with no stored policy (a
terminal one migrated from before the policy table, or a hub that withholds it) gives
`incomplete` with `errorCode: "no_ballot_policy"` unless `--no-proofs`, since otherwise the hub under audit would choose whether its
proofs are checked. The browser
verifier keeps proof checking optional, for its cost, and says so when it skips it.
The receipt file is `{"electionId", "pkgDigest", "paramsHex"}`; `--code` takes a
[verification code](#46-verification-code), resolved against the hub's params first. The report goes to stdout as JSON,
the same `Report` the SDKs return. The exit code is 0 for `verified` (for a receipt: verified and
counted), 1 for `refuted`, 3 for a verified check whose receipt is not counted, and 2 for anything
else, so a script can tell a bad hub from a failed run and a counted ballot from one that is not.
`verify group` reads the manifest with the pinned digest from `--hub` and runs
[the verification of a group](#verification-of-a-group); it prints `{verdict, error,
trustedListSha256, outcome}` with `verdict` `complete` (exit 0), `incomplete` (1) or
`error` (2): a manifest that does not verify or is not the pinned one, an
unreadable input. An `incomplete` outcome's `totals` are a partial sum. `watch group` polls every
shard until `end − 60 s` and prints the observations `verify group --observations` takes. `--dev`
accepts `http` hub URLs on loopback hosts.
A receipt whose params are not the election's authenticated params gives `incomplete` with
`errorCode: "receipt_params_mismatch"`, never `refuted`: a receipt is unsigned, so anyone could
write one that makes an honest election look refuted. The native check has none of the
browser's ballot-count limits ([Limits](#155-limits)). It does not create elections, vote or issue
credentials: the SDKs do that.

The `docker/` directory holds the images and compose files of a test network:

- `wardens.Dockerfile` builds every Rust binary (`wardens-hub`, `warden`,
  `wardens-cli` and `wardens-gate`), checks them with `scripts/no-test-hooks.sh` and runs them as
  user 10001.
- `webapp.Dockerfile` builds one web app, the explorer or the demo voting app (build argument
  `APP`), and serves it with nginx; the hub URL and preset hubs come from environment variables at
  start (`EXPLORER_*` or `VOTINGAPP_*`), and the voting app also takes the explorer's URL, for its
  links.
- `e2e.Dockerfile` holds the SDK's end-to-end suite and the Playwright suites of the explorer and
  the voting app, which `docker/e2e.sh` runs against the test network in this order: the SDK suite,
  the explorer suite, the gate's SDK suite (an election in each access mode through the gate's
  outbox), the voting app suite (each access mode in a browser, with an axe-core check of every
  page) and the explorer's `described` project on the elections that suite made. The Playwright
  steps are strict: a skipped test fails the run.
- `compose.hub.yml` runs one hub and the explorer, `compose.wardens.yml` three wardens against
  an existing hub, and `compose.testnet.yml` a whole network of throwaway keys: one hub on
  8700 with three wardens, the explorer on 8080, the voting app on
  8090 and the hub's [gate](#127-gate) on 8095, which writes its mail to an outbox volume.
  Environment variables of the compose file change the host ports, and `PUBLIC_HOST` the address a browser on another machine uses.

The test network starts the hubs with `--allow-any-organizer`, `--cors-origin '*'` and
`--cors-write-origin '*'`, which are for tests only. It has no TLS. A production deployment lists its organizers, names its origins and
puts a TLS proxy and a per-client rate limit in front of the hub ([Limits](#155-limits)). A warden dials an `https://` hub over `wss` (rustls, system roots).

### 13.7 Retention

Once an election no longer needs a party, the party deletes what the audit does not need, at
once and from memory too; nothing is kept for a grace period.

A warden. Seed destruction ([Secrets and backups](#154-secrets-and-backups)) is one transaction
that records it and deletes the warden's own ciphertexts and its validated packages with
`secure_delete` on, followed by the erasure of the seed file. The public data of the election is
deleted in a separate step that never delays or fails the first: a purge task, woken after every
destruction (a terminal push or poll, the expiry at `end + MAX_TALLY_DEADLINE`, start-up) and
every 60 s, deletes the election's `packages` with their public bytes (`package_blobs`, then
`package_bodies`), `batches`, `acks`,
`quarantine`, `complaints`, `census` and its ballot policy (`election_policies`, which the
validator then forgets) once the seed file is gone as well, with `secure_delete`
off, in transactions of at most 1,024 packages (about 52 MiB), 16 complaints (about 40 MB) or
one chunk of the smaller tables, and releases the database
between them, so the custody of other elections goes on. Its last transaction sets
`elections.purged`; a purge cut short resumes at the next start-up or pass. The `elections` row
and the publish-once rows (`tally_manifest`, `tally_exclusion`,
`tally_output`, `freeze_ack`, a few KB) stay: they stop the warden from acting on the election
again or signing a second, different message. A destroyed election is at no manifest: a
`TallyStart` for it is refused (`InvalidState`) before its purged log is read, so the warden never
binds a manifest or signs a Ready over an empty log. The warden then gives the space back by
paced `incremental_vacuum` steps and truncates its WAL; each pass does so while the free list is
not empty, so a stop between a purge and its vacuum loses nothing. The pace
(`wardens_protocol::vacuum`) holds each step near 100 ms: the first frees 256 pages, a step that
held the database over 100 ms halves the next and one under 25 ms doubles it, within 16 to 8,192
pages. After each step the vacuum pauses as long as the step took. A pass lasts at most 5 s and
ends at once while a custody offer or commit is being handled; the purge task runs the next pass
1 s later (at once after a destruction), purging first, so an election destroyed meanwhile is not
held up. One `info` line per run gives the pages freed, the steps and the total and longest hold.
The session forgets the election's entries when its worker is released and when it is purged.
After the purge a warden holds no ballot data of the election, and no longer re-derives the log
head from its own copy: the hub's archive is the only copy ([What the hub can and cannot
do](#63-what-the-hub-can-and-cannot-do)).

The hub keeps everything an audit of the election needs. Its terminal transaction
deletes the key of the election's ciphertexts with `secure_delete` on (for an election live at the
upgrade to schema 24, the ciphertexts themselves), so its size does not depend on the number of
ballots (it grows with the number of live elections, about 10 pages at 1,000). The purge runs after it, in
its own task: at once after each terminal transaction, at start-up once the hub serves (which
also purges the elections that ended before schema 19) and every 60 s. It first deletes the
unreadable ciphertext rows of every ended election, with `secure_delete` on, in steps paced to hold
the writer about 100 ms (16 to 8,192 rows, by the pace above) and never held up by custody. Then, election by election, in transactions of at most
about 64 MiB with `secure_delete` off, each one job of the single writer followed by a pause as long
as the job held it, so other elections' writes go in between (an election whose purge fails is
logged and tried again in a later pass, and stops no other), it deletes the election's `ingest_refused` rows, every `quarantine` row, the
`complaints` no frozen Ready lists, the `ready_entries` of Readys not frozen, and `running_sums`;
for a `Finished` election also the Readys not frozen, the `rejected_partials`
and the `warden_flags`. A `Failed` election keeps those, which show which warden was missing.
Deleting a `quarantine` row deletes its body; the queue is empty before the close. Before an election's
rows, if it was created at schema 23 or later (`proof_purge`), the purge takes the ballot
proofs the audit does not need: for a `Finished` election those of the logged packages outside
the counted set (superseded or excluded), for a `Failed` election every one; each body is reduced
to its envelope file ([Ingest queue](#65-ingest-queue), Storage), at most 64 MiB of proofs or 256
bodies a transaction. The writer does not wait for those files: a chunk is chosen on a read-only
connection, its envelope files are written and fsynced (one fsync each, then the directories), and
only then one job of the writer marks the bodies purged and unlinks their own files. A logged body of a
terminal election changes by its purge alone, so nothing can change under the chunk, and a body file
goes only after its envelope file is durable and its row marked: a crash at any point leaves at least
one of the two, and the next pass writes the envelope file again. Kept: `elections`, `election_keys`, `census`, `log_entries`, `log_packages`
with the `ballot_bodies` they reference and their files (every envelope, and the ballot proofs of
the counted set; a `Failed` election keeps none), `log_voters` and `log_proofs` (empty once the
upgrade to 23 moved them into files), `manifests`, `exclusion_sets`, `election_policies`, frozen Readys
with their entries, the complaints they list, `freezes`, `counted_tree`, `freeze_acks`,
`partials`, `abstains`, `results`, `election_metadata`, `election_events` and `election_wardens`;
`wardens` and `warden_seen` are not per election. The last transaction sets
`elections.purged_at`; `incremental_vacuum` steps at the warden's pace and in the same bounded
passes, each step its own writer job (its hold counts the forced WAL checkpoint that may follow
it) and none while an election has a batch offered or being committed, then an owed WAL truncation give the space back, on every pass while the free list is not
empty. The time of every terminal
transaction and purge is logged. Only the `no_delete` triggers of the purged tables are relaxed,
each to terminal elections, and the complaints trigger still refuses a listed one. New hub files
are created with incremental auto-vacuum; an older one is switched once, offline, with no
election between creation and its terminal state, by `wardens-hub --data-dir <dir> --vacuum`
(the same checks as `warden vacuum`). Wardens
are vacuumed one at a time, never leaving fewer than q + 1 connected for a live election. The
light receipt check, the full audit with ballot proofs and every explorer route keep working on
a purged election.

Properties given up after the purge: a rejected ballot can no longer be checked against its
complaint; the proof of a superseded or excluded package, or of any package of a `Failed`
election, can no longer be checked (its envelope can); warden accountability evidence (strikes, bans, rejected partials, late Readys, the
complaints of packages not excluded) is gone from a finished election; and a ballot the log does
not hold reads `Unknown` (explorer: `unknown`, with `pruned: true` on the election), whatever refused it, including one refused at the end
of the close drain after its 202. Nothing deletes a whole election: the hub keeps the audit core
of every election it ran, its description and every group object stored under it.

The gate. `gate.db` (schema 2; version 1 is migrated on open) records each election it serves
with its `end` the first time it serves it, once the organizer's creation signature over the
params verifies; it serves an election only before that `end`, so an election it forgot is never
served, and counted, again. The sweep first records, with the `end` the hub serves or else the
time of the sweep, every election the store holds bindings or mail counters of and has no record
for (served before schema 2). A sweep every 60 s deletes, in one
transaction, an election's bindings, its invitation counter, its per-address counters (the address
hashes) and its record, once `now > end` and the hub reports a terminal state, and in any case once
`now > end + MAX_TALLY_DEADLINE`, so a hub that is unreachable or no longer knows the election
delays the deletion by at most 24 h. Before `end` nothing is deleted, whatever the hub says. The
same sweep deletes the monthly mail counters of past months.

## 14. Costs and benchmarks

<!-- refreshed by BENCHMARK.md -->

The figures in this section are measured on one machine and are informative. BENCHMARK.md
re-measures them; where a figure below is not given, it depends on the code and the machine and
BENCHMARK.md has it.

### 14.1 Sizes

A package grows linearly with the committee. The public form, which the log holds and public
verification consumes, is `113 + ν·(10,272 + 8·nf)` bytes: each warden's slot is 32 bytes
of `cd_i`, 10,240 bytes of `t0` and 8 bytes per field. The full form the voter submits carries the
1,088-byte ML-KEM ciphertext in place of each `cd_i`: `113 + ν·(11,328 + 8·nf)` bytes. The envelope
adds 5,261 bytes (the voter's ML-DSA key and signature), and in CSP mode 3,309 more (the credential
signature, which the hub stores and wardens do not).

| ν | nf | Package (public / full) | Envelope (public) | Public packages of 10^6 voters |
|---|---|---|---|---|
| 5 | 2 | 51,553 / 56,833 bytes | 56,814 bytes | 52 GB |
| 5 | 16 | 52,113 / 57,393 bytes | 57,374 bytes | 52 GB |
| 16 | 16 | 166,513 / 183,409 bytes | 171,774 bytes | 167 GB |
| 16 | 64 | 172,657 / 189,553 bytes | 177,918 bytes | 173 GB |

Until the purge that follows the terminal state the hub also holds `1,088·ν` bytes of private ciphertexts per logged or
held package (5.4 GB at ν = 5 for 10^6 voters) and each warden 1,088 bytes of its own.
Wardens store the public packages and their own ciphertexts only. The hub stores every envelope (package, voter key and signature,
and the CSP signature in CSP mode) and every ballot proof: about 0.32 MB
more per ballot at ν = 5 and 8 fields at `0xB7` (0.44 MB at `0xB6`, 0.6 MB with the P16x4 proofs of
earlier elections, [Measured numbers](#143-measured-numbers)), about six times the package. Disk use per ballot measured before every election was verified is under [History](#144-history).

A custody offer to one member carries, per package, its digest, its body hash and that member's
1,088-byte ciphertext, about 1,154 bytes whatever ν: 1,185 KB for 1,024 packages and 4.7 MB at
`MAX_BATCH_PACKAGES`, under one 8 MiB chunk. Bodies, about 0.4 MB at ν = 5 and 8 fields, travel
apart, one copy per member or mirror.

### 14.2 Lattice code

Native cost of the lattice code (`wardens-crypto`, one thread of an AMD Ryzen 9 9950X3D without other
load, release build):

| Operation | Time |
|---|---|
| `expand_r`, one opening (4,608 coefficients, 127 thresholds scanned each) | 0.58 ms |
| `commit`, given `r` | 0.139 ms |
| `check`: expand, commit and compare, one warden's package | 0.72 ms |
| `check_share`: decapsulate, derive the seed and `check` | 0.73 ms |
| `Matrix::for_election` | 0.41 ms |
| `OpeningSum::add` | 0.016 ms |
| `CommitmentSum::add` | 0.001 to 0.002 ms |
| `check_aggregate` | 0.131 ms |
| `build_package`, the voter's whole package | 0.73·ν ms (3.65 ms at ν = 5, 11.7 ms at ν = 16) |

What that means:

- A voter at ν = 16 spends about 12 ms of native time on its 16 openings.
- A warden's `check_share` of a counted package at the tally costs about 0.73 ms, most of it
  `expand_r`: it re-decapsulates its own slot of the package and re-derives `r` (no per-package
  secret is stored), and reading, opening and summing run as a pipeline. Measured end to end the
  whole tally costs a warden about 1.44 ms of CPU per counted package, about 24 CPU-minutes at
  10^6, spread over the cores it has. The custody check costs the same `check` plus one
  decapsulation per package.
- The hub keeps running commitment sums of the whole log, updated in each commit, and at the close
  subtracts the superseded and excluded packages, so its close costs one pass over those packages
  only (about 7.5 ms at 4,200 packages). Every verifier rebuilds the sums from the log, one package
  at a time. Each then runs one `check_aggregate` per published partial, about 0.1 ms.
- A ballot proof verifies in 2.2 to 3.7 ms on one thread, about 2.4 ms at ν = 5 and 8 fields. Proof
  verification alone allows about 420 ballots per second per thread there; with the voter's ML-DSA
  signature (0.08 ms) and the parse, the hub's admission check runs at 400 envelopes per second on
  one thread and about 5,800 on 32 threads (BENCHMARK.md). At a warden the custody check adds
  0.73 ms per package.
- Proving a ballot under the shipped P64x4 profile takes about 450 ms natively and 0.8 s in WASM
  at ν = 5 with 8 fields, and 1.2 s and 2.3 to 2.4 s at ν = 16 with 16 fields (one thread, warm,
  [Measured numbers](#143-measured-numbers)).
- SLH-DSA signing (about 100 ms) is slow by design: a warden signs once per batch, whatever the
  batch size, and the hub handles the batches of one election one at a time, so the throughput of
  one election is roughly the batch size divided by the ack latency.

`wardens-sim run` writes a report for each run with the package size, the warden open time, one
`check_aggregate` over the sums of 1,000 packages, the machine details and the database sizes before
and after the close; [README.md](README.md#running-the-simulator) gives the command.

### 14.3 Measured numbers

AMD Ryzen 9 9950X3D (16 cores, 32 threads), rustc 1.99.1, release build, Node 22 (V8, simd128) for
WASM. The ballot rows prove under the shipped `0xB7` suite ([STARK security](#11-stark-security))
on one thread, with the fixtures of `crates/wardens-wasm/examples/fixture.rs` (arguments in the
first column), through `scripts/wasm-bench.sh` (three calls) and 21 native verifications. Times
are medians on a shared machine, so they are indicative, and the 22- and 23-bit grinding gives
prove times a long tail; memory and proof sizes are exact (proofs: mean of seven).

| ν / θ, ballot (fixture) | Native prove | WASM prove, warm (cold) | WASM memory | Proof | Native verify |
|---|---|---|---|---|---|
| 5 / 3, 8 approval fields (`5 3 8 light`) | 1.05 s | 2.3 s (2.1 s) | 198.2 MB | 318.6 KB | 1.4 ms |
| 16 / 9, 16 approval fields (`16 9 16 light`) | 2.1 s | 4.0 s (3.8 s) | 585.4 MB | 347.6 KB | 1.9 ms |
| 5 / 3, 32 ranked fields (`5 3 32 c=1000000,m=63,w=1,e=1,u=1`) | 1.2 s | 2.2 s (3.1 s) | 311.1 MB | 514.9 KB | 2.0 ms |
| 16 / 16, 48 fields of 20-bit values (`16 16 48 c=4,m=1048574,w=1,e=2,u=0`) | 2.4 s | 3.6 s (4.0 s) | 909.0 MB | 984.6 KB | 3.5 ms |
| 16 / 16, 64 fields of 20-bit values (`16 16 64 c=1,m=1048574,w=1,e=2,u=0`) | 2.2 s | 4.6 s (4.4 s) | 986.7 MB | 1,139.3 KB | 3.9 ms |

The SDK's shipped wasm (`crates/wardens-sdk-wasm`, `scripts/sdk-wasm-build.sh`) is built as this
harness is, with `simd128` and BLAKE3's wasm SIMD path. In Node, `ballot_prepare` (the proof and its
self-check) of the recorded 5 / 3 election of `crates/wardens-sdk-wasm/tests/fixtures` takes 0.79
to 0.85 s warm with that path and 0.93 to 0.98 s without; one STARK verify in the harness takes
3.4 ms with it and 3.0 to 3.1 ms without. Voters prove; the slower verify costs a browser audit of
2,000 ballot proofs under a second.

The same runs of the `0xB6` suite gave 435.2 KB, 470.4 KB and 1,111.3 KB for the first, second and
fourth rows (201.7, 594.8 and 961.2 MB, 0.45 to 1.6 s native), so `0xB7` proofs are 26 % smaller
at ν = 5 and 16 and 11 % smaller at the widest admitted policy, for about twice the prove time
(BENCHMARK.md "Ballot STARK, suite 0xB7"). Native prove includes the commitment check of every
warden. The prover's memory is almost all the low-degree extensions of the main, permutation and
quotient matrices, each about width × height × blowup, so it follows ν first and the width of the
policy second. The two widest rows take T_prod chunks of 16 (their estimate with chunks of 8 is over
the budget); the last is 99 % of the widest T_ballot a policy can have, which packing allows only
with a voter cap of 1 or 2, and the hub refuses to create it ([Ballot policy](#74-ballot-policy)),
while the fourth is the widest policy CI's gate checks. Mobile browsers often stop a tab well below
1 GiB. The P16x4 profile of earlier elections needs about a quarter of this memory (53 MB at
5 / 3 and 146 MB at 16 / 9, BENCHMARK.md).

Larger ballots, measured with P16x4 (BENCHMARK.md). "Heavy" is a voter cap of 10^6, values 0 to 15,
cost exponent 3, weighted with `max_weight = 2^32 − 1`: one lane per field. "Approval" is 64
approval fields, unweighted, voter cap 10^6, in 22 lanes. At ν = 5 a heavy ballot of 24 fields has a
proof of about 695 KB and an approval ballot of 64 fields one of about 652 KB; 64 approval fields at
ν = θ = 16 give about 795 KB. The largest proof in the benchmark grid is 959,225 bytes (32 ranked
fields with `unique_values` at ν = 16). The widest policy the circuit accepts (64 fields of 20-bit
values and a 62-bit cost range at ν = θ = 16, 22 lanes) gives 1,816,281 bytes, under half of
`MAX_PROOF_BYTES`; `largest_honest_proofs_fit_the_cap` pins that bound. Prove time grows with ν far
more than with the fields: one thread proves 1 to 64 approval fields in 155 to 182 ms at ν = 5 and
498 to 547 ms at ν = 16. `unique_values` adds `n(n−1)/2` columns: at 32 fields, the cap, 496.

An alternative proof system for the same ballot statement lives in `ballot-sumcheck-proof`
(five Libra-masked zero-checks and the linear claims batched into one sumcheck, over a
polynomial commitment with four interchangeable hash-based backends: p3's FRI, Basefold,
Ligero and WHIR) as a measurement benchmark; it is not wired into the protocol or
`PROOF_SUITE`. `crates/ballot-sumcheck-proof/BENCHMARK.md` compares every backend against
the STARK on the same `bench` fixture at ν ∈ {5, 16}.

End to end (`crates/wardens-e2e-verified/tests/bench.rs`, an ignored test: `cargo test --release -p wardens-e2e-verified --test bench --
--ignored --nocapture`), a hub and ν warden nodes in one process on 32 threads, 1000 proved ballots
of weight 1 admitted in batches of 50, close request to `Finished` with the result decoded:

| ν / θ | Close to result |
|---|---|
| 5 / 3 | 0.62 to 0.72 s |
| 16 / 9 | 1.66 to 1.69 s |

The hub's tick is 200 ms and the test polls every 100 ms, so the figures carry up to a few hundred
milliseconds of timer granularity.

The same test then checks one receipt both ways on the finished election, over loopback
(`HubClient::bytes_received`):

| ν / θ | Light check: download, time | Full check (no ballot proofs): download, time |
|---|---|---|
| 5 / 3 | 220,252 bytes, 3 ms | 63,944,703 bytes, 127 to 173 ms |
| 16 / 9 | 664,812 bytes, 8 to 10 ms | 192,648,714 bytes, 240 to 284 ms |

At 20,000 ballots (ν = 5) the light check downloads 220,487 bytes in 4 ms and the full check 1.28 GB
in 2.8 s. The full check grows by about 64 KB per ballot at ν = 5 (about 64 GB at 10^6 ballots)
with no revote, as here, and by about twice that when revotes spread over the log; the
light check grows only by its Merkle path, 32 bytes per doubling (20 digests at 10^6, about 221 KB
in all). Most of it is the partials, the r acks and the ν commitment sums. Building the counted-set
tree over 10^6 digests takes 245 ms on one thread, and a path is built and checked in under 10 µs
(`crates/wardens-protocol/tests/counted.rs`, an ignored test).

Complaint proofs, `complaint-bench` (`0xC6`, P32x4 with 36 queries and query, commit and batch
proof of work of 20, 8 and 20 bits, two processes of five proofs each, Intel i9-14900K, one thread
pinned):

| Kind | Prove, 1 thread / 32 threads | Verify | Proof | Peak RSS, 1 / 32 threads |
|---|---|---|---|---|
| seed claim | 1.66 to 1.74 s / 0.31 to 0.32 s | 31 to 32 ms (1 thread), 28 to 29 ms (32) | 2.0 MB | 1.12 / 1.15 to 1.16 GB |
| malformed claim | 1.68 to 1.70 s / 0.30 to 0.32 s | 31 ms (1 thread), 28 to 29 ms (32) | 2.0 MB | 1.12 / 1.16 GB |

Verify is the first check of a statement; a process that already verified it reuses the setup and
verifies in 6 to 7 ms. Proving is 4.6 times faster on 8 threads (0.36 to 0.38 s) and 5.4 times on
32. The `0xC7` complaints of `0xB7 0xC7` elections (P64x4, 30 queries) took 3.0 to 3.1 s on one
thread, 0.53 s on 32, 1.70 MB and 2.20 to 2.24 GB on an AMD Ryzen 9 9950X3D, and the `0xC5` ones
(P16, 45 queries) 0.92 s, 2.44 MB and 0.58 GB on the Intel host. Both proofs verify with the vendored
`p3-batch-stark`, which infers each instance's quotient degree once at setup instead of on every
proof (proofs are byte-identical either way) and gives `0xB7` ballot proofs their compact
openings.

### 14.4 History

These figures were measured on elections without ballot proofs, which no longer exist. They stay
as a record of the hub, warden and lattice costs and do not include the ballot proof; the verified
numbers are in BENCHMARK.md.

On disk (SQLite, after the close, ν = 5, 8 fields) an unverified election takes about
63 KB per ballot at the hub and 58 KB at each warden: 1,100,073 ballots took 69.7 GB at the hub and
63.8 GB at each warden, and each database wrote about 2.3 times its final size (WAL, then
checkpoint). Those figures were measured with version 7 packages, which logged every ciphertext;
version 8 stores about 5 KB less per ballot at each party after the deletion.
At schema 20 the hub writes each envelope once: with 10^6 ballots logged a 512-ballot commit
writes 21 MB of WAL instead of 51 MB, and the hub writes about 244 KB per ballot instead of
617 KB, about 40 % of it for the random-key indexes of the log and the queue (BENCHMARK.md "Hub
storage per ballot").

End to end on one machine, unverified, ν = 5, 8 fields (BENCHMARK.md): an election of 10^6 voters
(1,100,073 ballots with 10 % revotes) ingested in 35.5 minutes, 517 ballots per second on average
(the hub handles one election's batches one at a time, and the rate fell from about 770 to 380 per
second as the six databases on one disk grew), reached `Finished` 300 s after the close and passed
`verify_election`, which downloaded 131 GB in 126 s with 1.2 GB of memory. The hub peaked at 1.6 GB
of RSS and each warden under 0.9 GB. At the tally each warden spends 1.44 ms of CPU per counted
ballot. At ν = 16 the hub forwards about 3.2 MB per ballot to its wardens and spends about 17 ms of
CPU per ballot; 100,000 voters ingested at 74 ballots per second with all 17 databases on one disk.

## 15. Trust model and limits

### 15.1 Security contract

Every claim below is conditional. Where an assumption fails, the claim does not hold.

- **Parameters.** One lattice profile (id `0x01`): ring degree d = 256, 5 commitment rows, randomness
  rank 18 (4,608 coefficients per opening), each coefficient with |r| ≤ 127 and drawn from a discrete
  Gaussian with σ = 8 truncated at 127. Classical estimates (MATZOV, full estimator): hiding is
  171.9 bits under the hint model, which equals short-secret MLWE at σ_source = 4; binding is MSIS with
  bound `254N`, 282.3 bits (infinity norm) and 253.0 bits (Euclidean norm) at N = 10^6 counted ballots
  and 223.5 and 203.2 bits at N = 10^7. The smoothing loss at σ = 8 is about 2^-213.7. The voter cap
  is at most 10^6; 10^7 is an evaluated figure. The parameter scripts are in `crates/wardens-crypto/params/`.
- **Sampler.** The table is integer, with 192-bit precision, generated offline with exact interval
  arithmetic and a committed script. The statistical distance to the ideal truncated Gaussian is below
  2^-186.5 per coefficient (the generator certifies below 2^-185) and below 2^-147 per election, for
  10^7 sampled ballots, 16 wardens and 4,608 coefficients each (certified below 2^-145.57). The
  budget counts every sampled ballot, revotes included, not only the counted ones. Known-answer
  vectors for the NTT, the matrix, the sampler, the seed and the commitment are exposed as
  `wardens_crypto::lattice::kat::check`, which the tests run natively and `scripts/wasm-kat.sh`
  runs under wasm32.
- **Constant time.** Native lattice operations on secret data are constant time: Goldilocks add, sub,
  neg, mul and reduction, the NTT and the pointwise products of `r`, the lift of `r` into the field,
  the table scan of the sampler, seed derivation, opening sums and every comparison of
  secret-derived values (no secret-dependent branch, table index or early exit). The generated code
  was inspected for x86_64 and wasm32 on rustc 1.99.1 and MUST be inspected again on a toolchain
  change. It assumes that 64-bit multiplication has a fixed latency and that a wasm engine keeps
  `select` and `i64.mul` constant time; copies of the Keccak state made inside the `shake` crate are not
  zeroized. `Fp::pow` (variable time in the exponent) and `Fp::inverse` (which branches on zero) take
  public inputs only. Matrix expansion, the invertibility check and the aggregate check work on
  public data and are variable time. **The STARK provers are not claimed constant time.**
- **Tally integrity.** Given an authenticated frozen counted set, valid context-bound ballot proofs,
  and joint knowledge extraction of their short openings, an accepted incorrect warden aggregate
  yields an MSIS solution with coefficient bound `254N`, N being the number of counted ballots. The
  protocol checks the aggregate opening and its integer norm against the checker's own count;
  interpolation is applied only to public message sums. The assumptions are joint knowledge
  extraction of the ballot STARKs and MSIS. The full check builds the counted set and its
  commitment sums itself; the [light receipt check](#light-receipt-check) takes both from the r
  signers of the freeze certificate, so for it the claim also assumes fewer than r dishonest
  wardens (implied by fewer than θ, since r ≥ θ).
- **Share consistency.** The ballot proof constrains every share to the same Shamir polynomial. A
  passing ciphertext-derived opening equals the proven opening unless single-ballot MSIS binding or
  proof knowledge soundness fails.
- **Privacy.** Privacy is computational, against fewer than θ corrupted wardens, and relative to the
  authorized result and the public metadata. It needs at least two honest counted voters and no other
  aggregates (prefixes, per-chunk sums) published. Toward the public archive, and for a package none
  of whose delivery ciphertexts has been disclosed, it relies on the hint-MLWE assumption at the
  parameters above, SHAKE256 as the seed-derivation PRF and randomness expander, Blake3 preimage
  resistance for the hidden ciphertexts and the zero knowledge of the ballot STARK in the
  random-oracle model. Toward a party that holds delivery ciphertexts (the voter, a sequencer, the
  hub, the recipient warden, a recorder of the traffic) it also relies on ML-KEM-768
  confidentiality while that copy remains ([Privacy](#153-privacy)). It is not
  information-theoretic, not receipt-free and gives no coercion resistance.
- **Complaints.** A proven seed claim can exclude a well-formed ballot only after a public
  commitment-mismatch check. A malformed ciphertext is independently invalid. A disclosed seed reveals
  that warden's randomness and attempted share for one ballot, which on a valid ballot is its actual
  share, and it opens every package made under the same `(ct_i, ctx)`. Wardens and the hub refuse
  such a replay before anything is opened; the "P2 first" order of [Seed and malformed
  claims](#101-seed-and-malformed-claims) stays open to an attacker holding the voter's signing key
  together with a malicious hub. KEM shared keys are never published.
- **ML-KEM decryption failure.** An honest ciphertext fails to decapsulate with probability about
  2^-164.8, so "an honest ciphertext is never malformed" is not claimed. That probability, per
  ciphertext, is part of the honest-ballot exclusion budget.
- **Proof systems.** The ballot STARK reports at least 104.88 proven bits under DKT26 (a 2026
  preprint), 101.37 under BCHKS25 read literally (both list-decoding, weakest round, grinding
  included) and 104.88
  conjectured classical bits for one proof at every supported shape (100.18 proven under DKT26 for
  the P16x4 proofs of earlier elections), the complaint proof at least 105.05 under DKT26, 101.99
  and 100.20 under the two BCHKS25 readings (100.48 under DKT26 only for the `0xC5` complaints of
  earlier elections) and 107.06 conjectured. These are not 128-bit system claims, and they do not compose without loss over millions
  of ballots.
- **Election parameters.** The organizer's signature over `canonical(params)` anchors the
  committee, θ, q, the census root or the CSP key, the window and the ballot rules, and the election
  id names the organizer key. Wardens, voters and verifiers check both, so a hub cannot substitute
  another committee, even one drawn from the trusted list. Who may create elections on a hub is the
  hub's allowlist; wardens rely on that filter and key any election whose params pass their checks.
- **Ballot order.** A voter's counted ballot is its package with the highest signed `cast_at`
  ([Ballot order](#64-ballot-order)), not the last one logged. A holder of a signed ballot that was
  never logged can still submit it before the window closes; it counts only if no later ballot of
  that voter is logged.
- **Availability and coercion.** The construction does not prevent withholding, censorship, endpoint
  compromise or coercion. Fewer than θ available valid aggregate publications cannot reconstruct the
  tally.
- **A correct tally, not a complete one.** A verified tally is the correct weighted sum over the
  counted set a freeze certificate fixes, of ballots that are eligible and, with a validator, proven
  valid. It does not show that every submitted ballot was counted: the hub decides which batches enter
  the log. No honest ballot can be excluded by a complaint (up to the decryption failure above), but
  the hub can refuse it before it is logged.
- **Ciphertext binding is transitive.** Signatures, ballot proofs, receipts and `D_b` cover the
  public form, which holds `cd_i = H("kem-ct", ct_i)`; a `ct_i` is bound to them only through the
  collision resistance of that hash, and only for a party that checks it. Every user of a `ct_i`
  checks it first ([Custody](#25-custody)).
- **Custody is not final inclusion.** A custody certificate shows that q wardens stored a batch at a
  log position. Before that position is committed the hub can collect a certificate for another batch
  at the same position, so a certificate alone is no receipt of inclusion. The freeze certificate is:
  `verify_ballot_counted` answers from it.
- **Post-quantum primitives, no quantified quantum security.** Every primitive is built to resist
  quantum attacks (ML-KEM-768, ML-DSA-65, SLH-DSA, SHAKE256 and Blake3 with 256-bit outputs,
  hash-based STARKs, lattice commitments), but no bound covers the whole system against a quantum
  adversary: the bit figures above are classical, the STARKs have no quantum-random-oracle analysis
  here, and a 256-bit hash gives about 2^85 quantum collision queries.
- **The tally itself is public.** Ballot privacy holds up to what the weighted tally reveals; see
  [Privacy](#153-privacy).

### 15.2 Who is trusted for what

Wardens are assumed honest. They may be offline, slow or restart. There are no contribution proofs
and no zero-blinding ceremony; those are non-goals. The [aggregate check](#61-aggregate-check) removes
the trust in the wardens' arithmetic, and the [verified tally](#72-verified-tally)
removes the trust in their exclusions (an exclusion needs a complaint proof) and has every warden
check the hub's counted set, but a quorum of r wardens is still needed for liveness. A voter who uses the light
receipt check instead of the full one trusts the wardens once more: fewer than r of them may be
dishonest, since it takes the counted set and its commitment sums from the r signers of the freeze
certificate ([Light receipt check](#light-receipt-check)).

The organizer is trusted for what it signs. Its signature over the params fixes the committee, θ,
q, the census root or the CSP key, the window and the ballot rules, and every warden, voter and
verifier checks it, so no other party can change them. Which organizers may create elections on a
hub is the hub's allowlist (`--organizers`), with per-organizer and hub-wide caps on live elections;
a warden keys every well-formed election its hub forwards, so the hub's allowlist is the only
admission control; the warden still checks the params, the organizer's signature, the census and
the policy it fetches ([Binaries and the ballot policy](#133-binaries-and-the-ballot-policy)).

The hub is a single honest process. It is trusted for liveness, for which batches enter the log
and in what order, and for delivering one manifest and one exclusion set. It does not decide which
of a voter's ballots counts: that is the voter-signed `cast_at` ([Ballot order](#64-ballot-order)). It is not trusted for eligibility: every
warden and every verifier checks each ballot's census entry or credential and voter signature. Nor can it close
an election before its end without the organizer's signature, or make a warden destroy its seed
before an authorized close.
[What the hub can and cannot do](#63-what-the-hub-can-and-cannot-do) spells this out.

Eligibility is trusted differently in the two modes. With a census, the organizer signs the census
and the weights before the vote; nobody can add a voter afterwards. With a CSP, the CSP key is
trusted for eligibility and weights exactly as the census is, but it signs during the vote. A
compromised CSP can issue credentials to keys it controls, at any weight up to `max_weight`, until
the voter cap is full. It can sign two weights for one voter id; only the one in the voter-signed
package counts, and the key holder picks it and can change it by revoting. A credential cannot be
revoked and a lost one cannot be recovered.

For protocol integrity and liveness, under the cryptographic assumptions above, a sequencer and
the network are trusted for liveness only. They can drop or delay a ballot, and one that holds a
voter's signed ballot that was never logged can submit it later, until the window closes; it counts
only if its `cast_at` is that voter's latest. A voter who suspects a held ballot casts again. This
does not remove their exposure as ciphertext holders: a sequencer handles the full submission and
the network carries it, and privacy toward either rests on ML-KEM-768 while it keeps a copy
([Privacy](#153-privacy)).

A voter that sends a bad KEM ciphertext or a commitment that does not open under the seed it
yields gets the package excluded once a warden proves it with a complaint, or copies other
packages. Value range, the ballot mode and the polynomial degree are enforced: every ballot
carries a ballot STARK that the hub and every warden check and any verifier can re-check, so a
modified client cannot move the tally beyond what the ballot mode allows. If a proof or an
opening were ever unsound, so that a bad ballot got through, the partial sums would not lie on one
polynomial: with more than θ partial sums the consistency check fails and the election ends
`Failed(Inconsistent)` with no tally; with exactly θ the result is marked `NoCrossCheck`, which
says nothing was cross-checked.

In a group ([Election groups](#54-election-groups)) every hub of the group is trusted for the
liveness of all its shards: a warden runs one node per hub under one key, and the session answer
signs `challenge || warden_id` without the hub, so hub A can relay hub B's challenge and hold that
warden's session at B, stalling a shard there. It cannot forge an ack or read a ballot. A shard
that fails (for example `Failed(Inconsistent)` after an unsound proof) leaves the group
`Incomplete` until an amendment reruns that shard. A rerun is voted with the other shards' results
public, and an organizer with a shard's hub can cause one: every rerun and its cause is in the
outcome and the transcript. Honest hubs close no shard and serve no result before `end`; wardens
do not know groups, so a hub that forwards the organizer's signed close can close a shard early,
and only observers that watched before `end` detect it. The params flag `no_early_close` (wardens
refuse a signed close before `end − 60 s`) comes with the session-hub binding in the next protocol
version, before regional rollouts. "Before `start`" of a manifest is each hub's word: no warden
witnesses it; the pinned digest decides which manifest is the group. An organizer that controls
the hub of a rerun can withhold its amendment until the rerun's tally is known; the outcome names
every rerun and its cause, `watch group` records the amendments it saw and when, and a shard that
finished with its manifest is never replaced.

### 15.3 Privacy

Fewer than θ wardens, together with the hub and all public data, learn only the per-field tally of
the counted set. The claim is computational and holds under the conditions of the
[Security contract](#151-security-contract): at least two honest counted voters, and no aggregate
published beyond the wardens' `(S_i, R_i)`. The adversary sees every public commitment and every
published `R_i`, and the hiding argument accounts for that. Superseded and excluded ballots enter
no sum.

In a group each shard's tally and turnout are public: that is the owner's ruling, as in district
results of a national election. Under the district rule the organizer chooses the partition, so it
chooses whose aggregate is revealed; a unanimous shard reveals every vote in it. The floors of
[Election groups](#54-election-groups) (1,000 voters per shard, a district shard at least 1/8 of the
mean) and the `SmallShard` warning bound this, they do not remove it.

With one honest counted voter the argument fails: subtracting the corrupted voters' randomness from
`R_i` reveals that ballot's `r_i` for every publishing warden, and the public `t1_i` then reveals its
shares. Publishing every `S_i` reveals the aggregate Shamir polynomial, whose higher coefficients are
random and say nothing beyond the result.

All of this holds only if the hub chooses the counted set honestly. Wardens check the manifest
against the certified log and check that `exclusion_digest` recomputes, but they acknowledge any
batch. Each warden also checks
every complaint behind the set and recomputes the counted set before it acks the freeze, and no sum
is released without a quorum certificate, so no two sums cover different counted sets. Only provably
bad packages can be excluded, so with a colluding hub the privacy bound stays at θ colluding
wardens; the hub still chooses which batches enter the log.

A malformed claim reveals only the bit "this warden cannot decapsulate this package", which the
signed Ready list states anyway. A seed claim reveals more: that warden's randomness and attempted
share for that one ballot, and on a valid ballot its actual share. An honest warden never proves a
complaint about a package its own seed opens. The seed depends on `(ct_i, ctx)` only, so a seed
claim also opens any other package under the same `(ct_i, ctx)`: wardens and the hub refuse such
a replay before opening it, and the remaining "P2 first" order needs the voter's signing key and a
malicious hub ([Seed and malformed claims](#101-seed-and-malformed-claims)). KEM
shared keys are never published, and under the context-separated SHAKE model a seed does not reveal
`K_i`. The proofs must be zero-knowledge for the warden's key (see [What an election still
trusts](#73-what-an-election-still-trusts)).

Toward the public archive and toward the holders of delivery ciphertexts the claim rests on
different assumptions. For an honest voter's package, the public-archive claim holds only while none
of its delivery ciphertexts under the warden keys has been disclosed, including inside a complaint
about a different package that copied one. The public transcript holds, per warden `i`, the
commitments `t0_i` and `t1_i` of every package, the aggregates `(S_i, R_i)`, the ciphertext digests
`cd_i = H("kem-ct", ct_i)`, the ballot proofs and any published complaint evidence. The argument
relies on hint-MLWE at this profile's parameters for `t0_i`, `t1_i` and `R_i` (hiding as above); on
Shamir sharing for `S_i`, which together reveal only the aggregate polynomial; on SHAKE256 as the
seed-derivation PRF and the expander of `r_i`, both derived from `K_i`; on Blake3 preimage
resistance for `cd_i` over the hidden 1,088-byte ciphertexts; on the zero knowledge of the ballot
STARK in the random-oracle model for the proofs; and on the seed claims revealing one ballot's
randomness each, as above. All of it is subject to the [Security contract](#151-security-contract).
Keeping the ciphertexts out of the public transcript removes the ordinary ciphertext-based ML-KEM
attack surface; it is not everlasting privacy, nor a quantified quantum-security claim. A complaint
publishes its ciphertext irreversibly, also when that ciphertext belongs to an honest counted victim
whose package was copied: context separation protects the victim's seed from the copier's disclosed
seed, not from a later recovery of the KEM shared key from the published ciphertext. The voter, any
sequencer that handles the full submission, the hub, the recipient warden and any recorder of the
unencrypted delivery traffic (no TLS) can hold delivery ciphertexts. Privacy toward them rests on
ML-KEM-768 hiding `K_i` (IND-CCA2) while their copies remain. The hub deletes the key its copies are
stored under, and the warden its copies, by logical deletion only ([Secrets and backups](#154-secrets-and-backups)), and nothing makes a
sequencer or a network recorder delete. A breach of a holder before deletion, or a hub that does not
delete, gets every ciphertext it held; that is not protected against.

Public weights can reveal votes through the tally. With yes/no ballots and weights 1, 2, 4, …,
2^31, each voter's choice is one bit of the published weighted tally, and any weights that keep
voters' contributions apart leak the same way. The census and its weights are public before the
vote (in CSP mode, as ballots are logged), but nothing in the protocol refuses such weights: the
organizer, or the CSP, MUST NOT choose them.

Who voted, when, how often and which packages were excluded are public by design. Publishing raw
partial sums is safe only because the counted set is public. A protocol that hides voter identity
also needs zero-blinding: each warden adds a share of a random sharing of zero to its sum before
publishing it. With θ = 1 a single warden sees every vote, so that setting needs the
`allow_theta_one` flag, and the voter SDK refuses such an election unless the caller opts in with
`VoterPolicy { allow_theta_one: true }`.

The explorer API ([Explorer API](#135-explorer-api)) publishes more than the protocol routes did,
all of it already public in the log and the manifest: the list of every election with its
organizer's public key, state, window, committee size and aggregate counts (batches, logged
packages, voters), and per-election pages with each package's voter id, cast time and place in the
log. It serves no hub-local timestamp, so it adds no timing channel on the hub's clock beyond the
signed cast times. It never serves a package, a proof, a complaint or a delivery ciphertext whole,
and its readers cannot open the `cts` and `cts_keys` tables, so it does not widen the ciphertext exposure above.
A voter who checks a receipt through the light check or the `/ballots/{pkgDigest}` route tells the
hub which package she asks about, and her address if she connects directly; the explorer keeps
the ids in the URL fragment so the site that serves its code does not see them.

A ballot body is public by its address (`GET /bodies/{body_hash}`, [Body route](#body-route)):
anyone who knows or guesses a `body_hash` reads that voter's envelope and proof, which are the
public data of the log. A cache or mirror may keep a logged body for a year, also after the hub
purges its proof (owner decision 4); the route serves no ciphertext, so the cached copy adds
nothing to the ciphertext exposure above.

### 15.4 Secrets and backups

The only election secret a warden writes to disk is the per-election seed, in
`<data_dir>/secrets/<election_id>.seed` (mode 0600, the file and `secrets/` fsynced before the key
is sent). Per-package seeds, randomness vectors, shares and KEM keys are never written. The seed is
overwritten, fsynced and unlinked when the election has finished or failed after an authorized
close, and in any case `MAX_TALLY_DEADLINE` (24 h) after its `end`; the destruction is recorded in
the database before the file is erased, and the expiry runs on its own timer, apart from the
election queues. No use of the seed starts after either point; a complaint proof already running
may finish, and a prover reads the seed only once it holds a proving slot. Openings at custody and
at the tally go by chunks of packages (256 at the tally): a chunk already started may finish, and
no chunk starts after either point, one read ahead before it included, so such a tally publishes
nothing. A live election whose
seed is missing or does not match its key gets no custody ack and no new freeze ack.

Both databases hold delivery ciphertexts until a deletion point ([Custody](#25-custody)): the hub
every `ct_i` of each queued, logged or held package, a warden its own `ct_i`. The hub stores an
election's XORed with a stream of a 32-byte random key ([Hashing and domain
separation](#42-hashing-and-domain-separation)), created with the election in the same database
(`cts_keys`), and deletes the key in the transaction that records `Finished` or any `Failed` state;
from then on no row holds the key, and the purge deletes the rows ([Retention](#137-retention)). The
key's table is rewritten whole at every change, so no page keeps a deleted key. The stored form has no
integrity of its own: every user of a `ct_i` compares it with `cd_i`. For an election live at the
upgrade to schema 24 that transaction deletes the ciphertexts instead. The hub deletes a held
package's ciphertexts when it is dropped or rejected, and a queued package's when it is refused
([Ingest queue](#65-ingest-queue)); a warden deletes its own in the transaction that records the seed
destruction, and at start-up those of every election already destroyed. The terminal and the
destruction transaction, the creation of an election, the refusal of a queued package after failed
offers (`CustodyRefused`), the end of the close drain and the purge of the hub's ciphertext rows run
with `PRAGMA secure_delete = ON`, then `secure_delete` goes back to off. The warden then runs `PRAGMA wal_checkpoint(TRUNCATE)` once,
which a reader open at that moment prevents (logged). The hub's checkpoint task truncates the WAL
afterwards, in a later job, and repeats it until it succeeds ([Ingest queue](#65-ingest-queue),
Storage); the hub also truncates at a clean stop and at every start, before it serves. Until then the
WAL or the database file MAY hold the deleted key or ciphertexts: a hub killed before that and not
started again keeps the key in its WAL. A failed checkpoint is logged; it neither undoes nor fails the committed
transaction, and the warden goes on to erase the seed file. The deletion of a held package's ciphertexts when it is
dropped or rejected, of a queued package refused before its offer or for lack of room in the
quarantine, and of a pending batch that is replaced, run with `secure_delete` off.

What this gives: whoever copies the hub's files after the terminal state of an election created at
schema 24 and that truncation can open none of its delivery ciphertexts, even if the purge never ran. A copy taken before holds
the key and the ciphertexts of its time, and its key also opens every row, or copy of a row, that a later copy still holds: the purge deletes
the rows, not the copies in page slack named below. This is weaker than before schema 24, where those rows were
deleted with the state. Erasure is logical: SQLite zeroes only what one transaction frees.
Ciphertext bytes MAY remain in the database file afterwards, in the unallocated space of pages still
in use (a page split or merge leaves some) and in pages freed by earlier transactions: readable at a warden,
and at a hub for an election live at the upgrade to schema 24; at a hub for any other, only with a
copy of the key made before. While the hub serves, its writer puts no page in a temporary file ([Ingest
queue](#65-ingest-queue), Storage). The upgrade of the database at start and the offline commands can: their statement
journals are unlinked files in the system's temporary directory (`--vacuum`'s are in the data directory). The hub's process may keep the key in memory (the page caches of its connections included) until it stops, and
its connections' page caches and its writer's statement journals hold ciphertext pages there, so a core dump or swap may hold them. Nobody can verify that a party erased what it held. **A ciphertext-bearing database or its journal MUST be excluded from retained
backups, or destroyed on the same schedule.** A hub restored from a backup without its ciphertext
store cannot serve catch-up or re-admission for a live election, which SHOULD be treated as failed.

The hub's data directory holds `hub.db` and its SQLite sidecar files, and so the private delivery
ciphertexts: the hub creates it with mode 0700, sets an existing one to 0700, before the database
opens, and refuses to start if it cannot. It MUST NOT be shared with other local users.

The warden's identity key, `<data_dir>/identity.key`, must be a regular file of the warden's user
with mode 0600; the warden refuses any other. The warden's user is the process's effective uid,
read from `/proc/self/status`, or else as the owner of a file the warden creates (and removes) in
the data directory; if neither works the key is refused, never compared with the directory's
owner. It creates the data directory with mode 0700, and sets an existing one to 0700.

On the voter's side, the WASM `prove` zeroes the caller's witness array, but the prover's internal
buffers (traces, LDEs) are not cleared. A page SHOULD drop the WASM module after proving.

This is logical erasure on an ordinary filesystem, plus the best effort of `secure_delete`. SSD
remapping, filesystem snapshots, freed WAL blocks and backups are out of scope, so **`secrets/`
MUST be excluded from backups**, and nobody can verify that a party erased what it held.

New databases are created with `PRAGMA auto_vacuum = INCREMENTAL` (set before the journal mode;
the store reads it back and logs a warning when a file lacks it), and both bound their WAL to
256 MiB after a checkpoint (`journal_size_limit`). An existing file created without incremental
auto-vacuum is switched once, offline, by `warden vacuum --data-dir DIR`: it refuses while an
election holds a seed, since the copy would hold its own ciphertexts, and unless the data volume
has twice the file size free; it then sets the mode, runs `VACUUM` with its temporary copy in the
data directory and truncates the WAL.

**A warden database MUST NOT be restored from a backup during a live election.** The publish-once rule
relies on the database, and a restored one can sign a second partial sum over a different counted
set.

**The hub database MUST NOT be restored or rolled back for an election that has closed or has any partial
sum published.** Treat that election as failed and create a new one instead: a rolled-back hub can
close again over a different manifest, so different wardens would publish over different counted
sets, and sums over two such sets together reveal the sub-tally of the ballots where they differ.

### 15.5 Limits

- ν ≤ 16 and `nf` ≤ 64 (a verified ballot: up to 64 fields in at most 24 lanes).
- A group holds at most 1,024 shards of 1,000 to `MAX_CENSUS` voters; each shard has one hub that
  keeps its log, and its outage disenfranchises that shard while it lasts (mirrors serve reads
  only). `TurnoutOutlier` and the longest gap between logged ballots surface it.
- Ciphertext availability rests on the hub. A copy of the public log no longer lets a warden open
  a batch it missed: it needs its own ciphertexts from the hub, over its session, until the
  terminal state ([Custody](#25-custody)).
- Elections: the voting window `end − start` is at most `MAX_ELECTION_DURATION` (366 days), and at
  creation `end` is at most that far from now. A hub creates elections only for the organizer keys
  of its allowlist (`--organizers`; `--allow-any-organizer` is for development), checked before the
  census is decoded or any signature verified (`Unauthorized` otherwise). It holds at most 16 live
  elections per organizer and 1,000 in all (`--max-live-elections-per-organizer`,
  `--max-live-elections`); a creation over either cap gets `InvalidState` (409).
- By default at most 1,024 packages per batch (`max_batch`, `DEFAULT_MAX_BATCH`; the
  simulator raises the hub's limit to its `--batch` if that is larger), and never more than 4,096
  (`MAX_BATCH_PACKAGES`, which wardens enforce whatever the hub's setting); the 60 MiB byte cap
  below counts envelopes without their proofs, so 1,024 fit at ν = 5. A request is capped by
  `MAX_BODY_BYTES` of whole bodies, so every batch formed from the queue fits. The ingest queue's caps (per election,
  per hub, per voter) are in [Ingest queue](#65-ingest-queue); a request over the election's or
  the hub's gets 503 `Busy` with a random 2-5 s `Retry-After` before its body is decoded. The SDK
  backs off exponentially with jitter. `RetryPolicy::default()` sleeps at most 60 s in total
  between its up to 16 attempts. `RetryPolicy::backoff` is the base of that exponential wait, not
  a fixed wait between attempts, so a policy of many short attempts ends on the 60 s budget.
  The SDK also retries a 502, 503 or 504 whose body is not a hub error, as from a proxy. Request
  bodies being read or admitted share a hub-wide budget of `--body-budget-mib` (256 MiB, four
  64 MiB bodies, never below one); a body that finds no room within `--admission-wait-ms` (5 s)
  gets `Busy`. The budget counts declared lengths: the hub's memory for them is up to about twice
  the budget while a body is decoded, plus the 16 staging threads' body copies (at most 4 MiB
  each). The budget bounds the uploads in flight, not their speed, so `Sequencer::enqueue_batches`
  cuts its requests at `DEFAULT_REQUEST_BYTES` (16 MiB, about 31 proved ballots;
  `with_request_bytes` sets another size up to `MAX_BODY_BYTES`): sixteen slow bulk uploads then
  share the default budget instead of four. One client still sends its requests one after the
  other. A body not complete within
  `body_read_timeout` (120 s) of its reservation (a batch: of its prefix check), whether no byte
  comes or it trickles in, is
  refused with `BadRequest` and its reservation freed, so stalled uploads hold the budget for at
  most that long each. A batch for an unknown, finished, failed or not yet open election, or for one
  in key ceremony, closing, tallying or with an organizer close accepted and pending, is refused
  before its body is read (the stored state, read on a read-only connection; the worker's check
  stays authoritative). A close or extension body is capped at 64 KiB and read from a budget of
  its own (sixteen such bodies, each within 10 s), so uploads filling the body budget never keep the
  organizer from closing or extending.
- A submission holds its share of the body budget and, while its envelopes are checked, one
  admission seat, so unauthenticated requests can push honest submitters to `Busy`; they store
  nothing, since only an envelope signed by an eligible voter is queued. A deployment SHOULD put a
  per-client rate limit in front of the batch route.
- Staging a request's bodies runs after its admission seat is released, on at most 16 threads
  hub-wide; each holds one body copy (at most 4 MiB), so staging adds at most 64 MiB outside the
  body budget.
- The hub's database has one writer, 4 read-only WAL connections for the protocol API and 4 for
  the election workers (about 2 MiB of page cache each). The writer's page cache is 32 MiB, filled as it is
  used: enough that an enqueue group or a batch commit of ordinary size is written to the WAL once, at its
  commit, and that the pages many ballots share are not read again. A transaction that changes more than about
  28 MiB spills to the WAL before it commits. Lookups of random digests, voters and nonces still read, about
  three pages a ballot, in indexes that grow with the election. The readers keep SQLite's default: a reader
  drops its cache whenever the writer has committed since its last read.
  `GET /census`, `GET /log`, `GET /batches/{n}` and `GET /batches/{n}/packages` build large
  responses and share `--heavy-reads` seats (default 4); a request that finds none free within
  `--admission-wait-ms` gets `Busy`. Without those seats, unauthenticated reads could stall
  every election on the hub, not only slow it. A response keeps its seat until it is written (in
  64 KiB frames, each a copy, so a frame the connection still holds keeps 64 KiB, not the response)
  or its client goes away; one not written within `heavy_write_timeout` (10 s) plus its size at
  `heavy_write_rate` (1 MiB/s) is cut off: its seat, its encoded bytes and its queued frame are
  freed together, and the response ends in an error, so the connection closes when it is next
  written to. So clients that stop reading hold at most the seats for a bounded time each and then
  only the frame their connection took, and the next reader gets `Busy`.
- `GET /complaints/{i}/{digest}` (up to 4 MiB) and `GET /readys/{i}` (up to `MAX_WARDEN_TRANSFER`)
  take no heavy seat, since each warden fetches 4 complaints at once during a freeze check and
  4 seats would fail the freeze. They share a budget of their own, 128 MiB hub-wide: a request
  reads the stored length first and waits `--admission-wait-ms` for that room (`Busy` without
  it), so a waiting request holds no answer, and the answer holds its room under the same write
  deadline as a heavy read.
- Member seats for complaints and Readys. A request with the fetch token (`wardens-fetch`) of a live
  session of a committee member of that election takes room from that member's own
  `--member-answer-bytes` (default 16 MiB per member and election, a freeze check's 4 complaint
  fetches), never waited for; an answer larger than the room takes all of it alone, and beyond it
  the member waits for the public budget. Wardens send their token on these reads, on a client
  that follows no redirect. So clients that never finish reading can hold the public 128 MiB but
  not stop a freeze check, and a Byzantine member pins at most its own room until the write
  deadline: members add at most ν × 16 MiB, or ν × one Ready, to the 128 MiB. Public readers
  (auditors) still get `Busy` while the public budget is held; that needs per-client limits at a
  proxy. A warden reads a complaint the hub answered `Busy` or `Unavailable`, or did not answer,
  once more after 2 s; still unread, it refuses the freeze `Busy`, never as an invalid complaint,
  and its reconcile timer checks the freeze again.
- Explorer readers. `/explorer/v1` reads on two connections of its own, with at most 2 requests
  running and 16 waiting for at most 2 s; the rest get 503 code 5030 with `Retry-After: 1`. The
  SQLite authorizer allows only reads and refuses the `cts` table. Each request has a work budget
  of 20,000,000 SQLite VM steps (`HubConfig::explorer_work_budget`, no flag); a query over it is
  interrupted and answered 503 code 5031, never 500 and not retryable. A page is at most 100
  items and a response at most 1 MiB. Explorer traffic therefore never takes a protocol read
  connection, but a flood of it can keep every explorer reader busy.
- The election list is bounded by its work budget, not by an index. `ballotCount` is `sum(k)` over
  the batches of each listed election, so a page costs about its `limit` times the batches of
  those elections, and a hub with elections of very many batches answers 5031 for a large page.
  The page is the lever (`limit` 1 to 100). Keyset pagination, which would not read earlier
  elections, is a follow-up.
- Heavy reads. `GET /census`, `GET /log`, `GET /batches/{n}` and `GET /batches/{n}/packages` share
  `--heavy-reads` seats (default 4, at least 1); `N / 2` of them, rounded down, serve only
  requests that look like a native client's. A request with an `Origin`, `Sec-Fetch-Site` or
  `Sec-Fetch-Mode` header waits for the other seats only, so browser pages cannot take the seats
  of wardens and the SDKs. The reservation is best effort: a browser's `no-cors` request to a
  plain-http hub sends none of these headers, and any client can omit them. A page can therefore
  still hold the unreserved seats, and nothing stops a script from holding all of them.
- Caching of audit data. `GET /census`, `GET /log` (whole or a page), `GET /batches/{n}`,
  `GET /batches/{n}/packages` and `GET /policy` answer `Cache-Control: public, max-age=31536000,
  immutable` once the election is `Finished` or `Failed`, and `no-store` before: the state is
  read in the same read transaction as the data, so a log page read before the close is never
  marked final. A terminal election keeps all of it ([Retention](#137-retention)), and every
  byte is checked by the verifier, so a CDN or mirror in front of the hub serves each object
  once for any number of auditors. Every error answer of the hub is `no-store`.
- Every batch, in every election, takes at most 60 MiB of envelopes without their proofs, with
  framing (`MAX_BATCH_BYTES`, `batch_public_bytes`), so its catch-up response stays under 64 MiB;
  `Sequencer::enqueue_batches` cuts a larger submission at `MAX_BODY_BYTES`. At ν = 16 and 16
  fields that is about 325 packages.
  The shared batch check refuses a larger batch (`BatchCheckError::TooLarge`) for every caller: the
  hub, a warden's custody offer and catch-up, before any envelope is checked.
- A voter cap `N` (census size or `max_voters`) of at most 10^6, each weight in `1..=2^32-1`
  (`MAX_CENSUS_WEIGHT`), request bodies of at most 64 MiB, and
  `max_value * N < p`. A warden stores the census of each census election it serves, as a sorted
  list of 40-byte entries (about 40 MB at 10^6 voters); the census root is hashed while streaming. The cap also keeps `N · 127` below `(p − 1)/2`, which the aggregate bound needs. In
  CSP mode the hub stores each logged package's 3,309-byte credential signature (about 3.3 GB at
  10^6 ballots); wardens check it and do not store it. The packages alone take
  about 57 GB at ν = 5 and 183 GB at ν = 16 for 10^6 single-ballot voters, at the hub and at each
  warden.
- The log carries every custody certificate as held at the commit (7,963 bytes an ack, usually ν
  acks): about 40 KB per batch at ν = 5 and 127 KB at ν = 16. `GET /log?from=k&limit=n` serves one
  page: the entries from batch k, at most n and at most `MAX_LOG_PAGE` (1,024), cut before the page
  would pass `MAX_BODY_BYTES` (64 MiB), so a page may hold fewer entries than asked, but never
  none while entry k exists. A page is read in one snapshot. A malformed query, or `limit=0`, is
  refused `BadRequest`. Without `limit` the hub serves the entries from `from` (default 0) whole
  unless their encoding would pass `MAX_LOG_BYTES` (1 GiB, about 26,800 batches at ν = 5 and 8,400
  at ν = 16): that request is refused `BodyTooLarge` (413), sized from the stored certificate
  lengths before any entry is decoded, so no request makes the hub hold more than one page or
  1 GiB of log. The SDK reads the log in pages from batch 0 up to the final manifest's
  `batch_count` (`LogPages`). Each page must start at the batch after the previous one or the
  check fails with `LogPosition`, so a hub cannot skip, repeat or reorder entries or keep a reader
  in place. Entries past `batch_count` are refused before their certificates are checked, and a
  log that ends early fails the head check. Each page is checked as it arrives: its chain from
  the head the previous page ended at and every certificate, in log order, the same checks as on
  the whole log. Only 72 bytes per batch are kept. A hub that answers the page query with
  `BadRequest`, as one older than pages does, is read whole once instead, at most 1 GiB (256 MiB in
  the browser). A warden's catch-up still asks for the entries after its own in one response
  (`?from=`) and accepts at most 1 GiB, so a warden that lost its database cannot catch up on a
  log over 1 GiB. Raise the warden's `--http-timeout-secs` if you expect a catch-up over a few
  hundred MiB. Paged catch-up is future work.
- Verified elections: a ballot proof takes at most 4 MiB (`MAX_PROOF_BYTES`), and a batch's
  envelopes without their proofs at most 60 MiB with framing (`MAX_BATCH_BYTES`); the hub refuses a
  larger batch with `BatchTooLarge` before admission. So each catch-up batch response, certificate
  included, stays under the warden's 64 MiB response limit, and proofs travel one body at a time on
  the body route; a custody offer over 8 MiB travels in chunks (below). Catch-up fetches one batch per request; only
  the log itself is fetched whole (above). The proof cap bounds what decoding a proof can build
  ([STARK security](#11-stark-security), "Untrusted input").
- A warden re-opens the counted set at the tally, about 1.44 ms of CPU per counted package as
  measured end to end (10^6 packages: about 24 CPU-minutes, spread over its cores). The hub keeps
  the commitment sums of the whole log as it commits batches and, at the close, reads again only the
  superseded and excluded packages to subtract them, during which that election's hub worker handles
  no other command (its queue holds 1,024; a full queue answers `Busy`). Every verifier adds up the
  commitments itself, streaming through the log: one read of every logged package (183 GB at 10^6
  voters, ν = 16, 16 fields). The only bound on a sum is `tally_deadline`.
- Large messages travel in chunks of 8 MiB (`CHUNK_BYTES`) under one frame id, one open transfer per
  session, and the receiver checks a digest of the whole message on reassembly. One chunked message
  is at most 768 MiB (`MAX_TRANSFER_BYTES`), and a warden's at most 65,048,576 bytes
  (`MAX_WARDEN_TRANSFER`: a Ready that lists a 64-byte entry per voter at the 10^6 voter cap, plus
  1 MiB).
  All warden sessions together hold at most `transfer_budget` (about 186 MiB, three such messages)
  in open transfers, counted on bytes received, and one session at most a third of it, so two
  sessions never leave a third without room. A chunk that finds no room within `transfer_idle` (60
  s, served in arrival order) drops its transfer with `Busy` and the session stays; the warden sends
  it again at its next reconciliation. A transfer whose next chunk does not arrive within
  `transfer_idle`, or that is not complete within `transfer_deadline` (15 min), is dropped with its
  session. The hub enforces these timers on the transfers it receives. A warden has no timers on
  the transfers it receives; it bounds what it sends to the hub to 64 MiB per session
  (`MAX_OUTBOUND_BYTES`), each write within `--http-timeout-secs`, and the pushes it holds to 512 MiB
  across its sessions (`MAX_INBOUND_BYTES`). A complaint blob takes at most 4,195,425 bytes
  (`MAX_COMPLAINT_PROOF_BYTES`). No message holds more
  than one complaint proof, so the number of complaints is bounded by the voter cap, not by a message
  size: a Ready takes 64 bytes per listed package, and wardens and verifiers fetch, check and drop
  proofs one at a time.
- A session handles at most 32 warden-initiated frames at once (more get `Busy`), and each
  election worker queues at most 1024 commands; a full queue answers `Busy`, drops a tick, or
  makes a close wait. The hub checks complaint proofs on a hub-wide pool of up to
  `MAX_PROOF_THREADS` (32) threads, fewer on a machine with fewer cores.
- The re-admission backoff of each held package, and whether it is offered only alone, live in
  the hub's memory. After a hub restart every package held for `quarantine_timeout` is due
  again (still one offer per worker step, between batches), its backoff starts over, and one
  that was offered alone may go once into a window, where a NACK isolates it again. Rows,
  strikes and the close request are persisted.
- Verified elections hold at most `max_quarantine` (10,000) packages in quarantine through NACKs
  at once per election, and at most `max_held_per_warden` (1,000) on one warden's NACKs; parked
  packages are outside both caps, about 0.7 MB each, and new batches get `Busy` while the election
  holds `max_quarantine + max_parked` (11,000) packages or `max_held_bytes` (4 GiB). A voter has at
  most one held package: a later-cast one drops it, and an earlier-cast one is refused
  ([Ballot order](#64-ballot-order)). A dropped or re-admitted package keeps only its digest.
- Sizing. Write t_p for the time one complaint proof takes on one thread, s_p for its size, t_c for
  the time to check it, and k for `proving_slots`; the injected complaint prover determines all
  three. A warden proves k / t_p complaints a second, complaints of logged packages first. The hub's
  own path (load, parse, store on the election worker) took 44 ms per 1 MiB complaint sent one at a
  time in a release build with an instant verifier
  (`the_hub_checks_an_uploaded_complaint_in_bounded_time`). A bad package sent during voting is
  NACKed, proved, uploaded and rejected at that rate while voting goes on; it costs the close
  nothing. The close carries only the residual: every bad final package logged without its targeted
  warden's proof. That is a package logged while the warden was offline at its admission; one it
  NACKed when its NACKs no longer held (beyond `max_held_per_warden`, after `max_unproven_nacks`
  strikes, or later than `nack_grace` because it was busy, or than `late_after`, 2 s to
  `nack_grace`, once it is marked late); and one re-admitted after
  `quarantine_timeout` because the warden's proving was behind, which needs more than k × 120 s /
  t_p bad packages aimed at it within one `quarantine_timeout`. All but the first need only voters,
  sent in the last minutes or under sustained load. A package NACKed while the quarantine is full is
  refused, not logged. The election fails only if, for each of ν − r + 1 targeted wardens, that
  residual exceeds what it proves in time: about k × (time left after it caught up) / t_p. Without r
  complete Readys there is no freeze before `tally_deadline` (1 h, which the organizer can extend to
  24 h with `POST /extend`), so a warden back at the close proves at most about k × 3600 / t_p
  packages, up to 24 times that with the extension, and only while q of the other wardens can still
  ack them at admission. Each needs its own census entry or credential, its voter's signature and a valid ballot
  proof, and names its `voter_id` publicly. At the freeze each warden and each verifier checks one
  complaint per excluded package, skipping the packages it listed itself: (ν − 1) × residual × s_p
  of hub egress to the wardens plus residual × s_p per verifier, and residual × t_c of checking
  each. Raise `proving_slots` or `ready_deadline` (and `tally_deadline` with it) for a larger
  margin.
- Bandwidth. Every warden reads every body once, from its mirrors or the hub, so hub egress is at
  most ν bodies per ballot, less what the mirrors serve (ν = 5 with the ballot STARK's 0.43 MB proofs
  at 8 fields and a 57 KB package: about 2.5 MB per ballot, about 250 GB for 100,000 ballots), and
  every auditor also downloads one complaint proof per excluded package.
- Body fetches at a warden. Sources are the `--body-mirror` list in order, then the hub, which is
  never skipped; every request carries the fetch token, hex, in `wardens-fetch`. A read takes at
  most the announced length (refusing a `Content-Length` that differs), follows no redirect, and
  ends after 10 s without a byte or 60 s in all. A mirror that serves a wrong length or address,
  or stalls, is skipped 60 s, doubling to 10 min while it keeps failing; its 404 or error moves on
  to the next source. The hub's 404 or 410 drops the item at once; a wrong body from the hub is
  read once more, then that digest is `Unavailable`. At most 16 fetches run per election and 64 on
  the warden, offered items before announced ones, so the buffers stay under 64 ×
  `max_body_len`. An election holds at most `ANNOUNCE_WINDOW` announced items queued or in flight,
  and under 2 GiB free nothing is pre-fetched; announced items over the window, longer than the
  params' `max_body_len`, or under the disk floor are reported `Unavailable` without a read and
  fetched on the offer. An announced digest is queued once; an offer's items, at most
  `MAX_BATCH_PACKAGES`, replace the election's earlier offered items.
- Announcements at a warden. A warden takes `EnvelopesAvailable` only for an election it holds
  that has not ended, and keeps no state for any other; from the session it takes at most
  `MAX_PUSHES_PER_SEC` a second per election (bursts of twice that) and reads its store at that
  rate for elections it does not know, dropping the rest, so a flooding hub only loses its own
  hints. Items whose body the verified set holds with the announced `body_hash` are reported
  verified at once, not read again, and a new session reports every announced item again (the
  hub's marks may be gone). An election that ends drops its announcement, fetch and report state.
- Wardens and the hub verify the ballot proofs of a batch on up to `MAX_PROOF_THREADS` (32)
  threads, fewer on a machine with fewer cores (about 2 ms per proof); the reported failure is the
  lowest failing position.
- `verify_verified_election` streams the batches: they keep about 150 bytes
  per ballot plus up to 4 batches in flight (at most about 256 MiB), and download every logged
  envelope, about 62 KB per logged package at ν = 5 and 189 KB at ν = 16 (62 GB and 189 GB at
  10^6 packages), more with the ballot proofs of an audit. Excluded packages are kept for their
  complaints up to 64 MiB (16 MiB in WASM); batches holding one past that, or a package a log out
  of rank order lists before an older one of its voter, are downloaded twice.
- The hub queues at most 64 pushes per warden session. A warden that falls further behind is
  disconnected, then reconnects and catches up.
- The hub checks the 16 KiB size limit of the `SessionAuth` frame only after it has received it,
  and the socket accepts messages of up to 8 MiB plus framing (the limit is set per socket at the
  upgrade). So an unauthenticated WebSocket can make the hub buffer that much for
  `auth_timeout` (10 s) before it is dropped; a per-address connection limit in front of the hub closes
  this. Authenticating in the upgrade
  request, or a handshake under a small message limit, is future work.

Not in scope: TLS, rate limiting, hub replication, committee selection, on-chain anchoring, and the
backup policy of warden machines.

### 15.6 Limits of the proofs and the binaries

- Proof size. A `0xB7` ballot proof is about 0.32 to 0.51 MB for the measured shapes, and 1.14 MB
  for a policy near the widest one, under the 4 MiB cap. Each FRI query opens a full row of every
  table, so size follows total width and query count. The hub stores and checks every proof, so
  this costs bandwidth and disk, not correctness.
- Prover memory and time. The voter proves in one thread, in the browser for the web SDK. At
  `0xB7` that takes 0.2 GB and about 2 s at ν = 5, 0.6 GB and about 4 s at ν = 16, and up to
  0.99 GB and 4.6 s near the widest policy (desktop Node, [Measured
  numbers](#143-measured-numbers)); most of the time is the proof of work, whose tail is long. A phone is slower and may stop a tab that large: a voter whose
  device cannot prove cannot vote. The hub refuses only policies estimated over 1 GiB
  ([Ballot policy](#74-ballot-policy)); nothing checks the voter's device.
- Table heights. T_ntt has 128 rows up to ν = 7, 256 up to 14 and 512 above; T_prod has 128 rows
  up to ν = 4, 256 up to 8 and 512 above with chunks of 8 (`0xB7`, most policies), and 128 up to
  ν = 8 and 256 above with chunks of 16. Those are where the cost steps up (see [Measured numbers](#143-measured-numbers)).
- Lanes and fields. T_prod's width grows with the number of lanes and T_ballot's with the number
  of fields; the statement is measured up to 24 lanes and 64 fields, so policies beyond them are
  refused. Uniqueness costs `n(n−1)/2` columns and is capped at 32 fields.
- Census or CSP. In census mode voters and weights are fixed when the election is created; a
  voter enrolled later cannot vote. In CSP mode voters enrol during the election, up to the voter
  cap, and nothing is fixed before voting. A voter who loses its key cannot vote again in that
  election: there is no key recovery.
- Public weights. The census or the credential gives every voter's weight and each proof carries
  its voter's, so
  weights are not private, and they can reveal votes through the tally: with yes/no ballots and
  weights 1, 2, 4, …, each vote is one bit of the published weighted tally. Nothing refuses such
  weights; the organizer must not choose them.
- Browser page. The WASM prover is timed in Node (V8). The TypeScript SDK runs it in a worker, in
  Node and in browsers ([TypeScript SDK](#typescript-sdk)); its proving time in a browser is not
  measured here.
- Policy distribution. The policy reaches the hub with `CreateElection` and the wardens from the
  hub; the signed params fix its rules through `ballot_rules`, so a wrong policy makes the hub
  refuse the creation and a warden refuse to key. No CLI builds one: the Rust and TypeScript SDKs
  build it and send it with the create request. A registered policy is never replaced.
- Production binaries. The one hub and the one warden serve elections with a registered policy
  only, from creation and the key ceremony on. Built together with the e2e tests, the wardens
  crates carry their `test-hooks` code (inert by default); release builds use `-p wardens-daemons`,
  and `scripts/no-test-hooks.sh` fails on a release binary that carries a test hook or the test
  proof checker.
- Residual complaints. A residual larger than the same ν − r + 1 wardens can prove before
  `tally_deadline` still fails the election ([Proven complaints](#10-proven-complaints)); all but the
  offline case need only voters, sent in the last minutes or under sustained load. The hub path of
  one complaint is about 70 ms end to end; its throughput under parallel uploads is not measured.
- Liveness under a lying warden. A lying NACK holds an honest package for at least
  `quarantine_timeout` (2 min, longer after backoff), and the close waits for held packages up to
  `tally_deadline` from the close request or the scheduled end; one still held then stays out of
  the tally. A silent connected warden costs at
  most `silent_batches` × `nack_grace` (30 s) per silent spell, and one that answers late but
  inside the grace that much until it is marked late, then `late_after` per batch (at most twice
  the round, at least 2 s); a warden that lowers its progress
  slowly can keep the freeze waiting until `ready_deadline`.

#### TypeScript SDK

`@vocdoni/wardens-sdk` (`packages/wardens-sdk-js`) runs the Rust client and verifier compiled to
WebAssembly (`wardens-sdk-wasm`), in Node 22 and in browsers. It reads the explorer API, creates
and closes elections, builds and casts ballots, issues CSP credentials and verifies elections and
receipts. No protocol or verification logic is written in TypeScript. Its limits are these.

- The `.wasm` and its glue are one build. The SDK compiles the file's sha256 in and checks it
  before every compile; other bytes are refused. The pin shows that the SDK runs the binary it was
  built with, not that the binary is correct or that the code that served the SDK was honest.
- The trust anchor is the trusted list the caller supplies, from the organizer or the wardens. The
  SDK embeds no hub and no list, never falls back to another list, and never calls what the hub
  states about itself verified. A `selfConsistency` check against the hub's own warden list is
  allowed only when no list is configured, and its report says `trustSource: 'hub'`.
- Every parameter, key set, census and policy is used only after it checks against the
  organizer's signature and the list. A report belongs to the run that made it.
- Seeds live in a keys worker of the runtime and leave it only through `exportSeed` of an
  extractable key. Every byte that comes from the hub is parsed in a worker without keys. A
  `WardensSigner` may be a device or another process; the SDK checks every request before it asks
  the signer to sign.
- A browser tab verifies at most 100,000 ballots, or 2,000 when it checks every ballot proof, and
  holds the whole run in memory. Above that it refuses with the equivalent `wardens-cli` command.
  In Node the SDK applies no such limit.
- Seeds, votes, credentials and package bytes are never logged, and hub text stays on the error
  object, cut at 512 characters.
- Recovery after a lost answer is the caller's: `onPrepared` and `onBuilt` hand over the draft
  election or the signed ballot before the first POST. A ballot whose outcome is unknown can be
  followed by its receipt but is not retried with a new signature.
- `castBallot` returns once the hub queued the ballot (`status: 'queued'`), which certifies
  nothing; `waitForBallotStatus` follows it to `logged`, with the certificate checked from
  `GET /batches/{n}/digests`, or to `refused` with the reason ([Ingest queue](#65-ingest-queue)).
  It polls after the hub's `retryAfterMs`, taken between `pollIntervalMs` (default 250 ms) and
  10 s, and without a hint from `pollIntervalMs`, doubling to 10 s; its timeout
  (by default 120 s to `logged`) ends only a queue that does not move: a poll that finds `ahead`
  lower than the last one keeps the wait going 4 × `retryAfterMs` past it, taken between 1 s and
  10 s. A logged ballot is certified only from the batch its status names. Every POST carries
  `wardens-protocol`; a 408 and a proxy's 502-504 or 520-524 are retried, since a resend
  of the same envelope is answered as already queued or logged.
- Writes from a page need `--cors-write-origin` on the hub; a page that reads needs
  `--cors-origin` ([CORS](#cors)).
- A stored election description is returned by `api.elections.metadata` only after WASM binds it
  to the election id and its params ([Election metadata](#45-election-metadata)); a mismatch is an
  error, never a label. A verification code is resolved against the digest of the params the hub
  serves before any receipt check ([Verification code](#46-verification-code)). The gate client
  solves the gate's proof-of-work challenge with WebCrypto, which proves nothing about the voter.

## 16. Building a voting protocol on it

The crates give you threshold tallying and ballot custody. A production voting protocol built on
top of them gets the ballot validity proof and the complaint proof from `wardens-circuit` and
`wardens-complaint`, and has to add what this proof of concept leaves out:

| This repository | What a production protocol adds |
|---|---|
| Raw partial sums, public `voter_id` | Zero-blinding of partial sums, required once voter identity is hidden |
| Hub batch log and `log_head` | Anchoring the log head somewhere the voters trust, such as a blockchain |
| Catch-up from the hub | Catch-up from other wardens or archives, checked against the batch digest `D_b` |
| Per-election KEM keys, deleted after the tally | A key-rotation policy that fits the protocol's election schedule |

## 17. Relation to DAVINCI

The crates are independent of any voting protocol, but they were built with one use in mind:
[DAVINCI v3-PQ](https://spec.davinci.vote/v3-pq/), Vocdoni's post-quantum voting protocol, where
Shamir shares with lattice commitments replace threshold ElGamal for ballot secrecy and warden
custody replaces Ethereum blobs for data availability.

The table maps each piece of this repository to its counterpart in DAVINCI v3-PQ. It comes from
the design notes. "Proposal" is Vocdoni's warden-custody data-availability proposal for
DAVINCI, and "the paper" is the Shamir shares paper this design builds on; neither is
published in this repository.

| PoC | DAVINCI v3-PQ |
|---|---|
| CanonicalPackage version 8 (with `voter_id`, the weight, 32-byte nonce, signed `cast_at`; public form with `cd_i` per slot) | v3 §5.1 CanonicalPackage (voteID, pkgCommit); the port maps `voter_id` to the slot / PQ key binding |
| `pkgDigest = H("pkg-digest", ...)` (derive_key context) | v3 §5.1 unkeyed `Blake3(CanonicalPackage)`; the port switches to v3's |
| No ciphertext digest `d`; `pkgDigest` (signed by the voter) covers each `cd_i = H("kem-ct", ct_i)`, so the ciphertexts | paper §4 `d = H(c_1..c_ν)` in the `R_cast` statement; a port with a ballot proof must bind the ciphertexts (`d` or `pkgDigest`) into the proof statement |
| `D_b`, `CustodyAck` (binds `batch_no`, `prev_head`), `CustodyCertificate` | proposal §4.3 (digest, ack) and §4.4 (acks verified in the ZisK batch guest; `D_b` in public outputs) |
| Hub batch log + `log_head` | L1 `ProcessRegistry` state roots + `archiveAcc` |
| Hub catch-up | warden peers / archives authenticated against `D_b` |
| Revotes, highest signed `cast_at` wins, public `voter_id` | not in the paper (its board takes one ballot per voter); v3 §5.3 / §9.2 with hidden writes and θ-gated write logs |
| `counted_set` + exclusion set from honest reports | v3 §9.2 / §10.1 with complaint proofs |
| Raw partial sums, no zero-blinding | v3 §10.3 zero-blinding, mandatory once `voter_id` is hidden |
| Sit-out rule | v3 §9.2 "complains in time or sits out" |
| `BallotValidator`, the ballot STARK of `wardens-circuit` | v3 §6 ballot STARK, or the light-validity / VOLE alternatives |
| Per-election KEM keys, crypto-shredded seed | v3 §4 per-epoch registered keys (to be reconciled in v3) |
