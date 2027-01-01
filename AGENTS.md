# AGENTS.md

Instructions for coding agents, and for people, working on this repository. [README.md](README.md)
is the usage guide and [SPEC.md](SPEC.md) the specification.

> **Keep SPEC.md in step with the code.** Any change to the protocol, a format or encoding, a
> limit, a security assumption, the trust model or a measured cost updates SPEC.md in the same
> commit. README.md stays a usage guide. Docs describe the current state only: no history, no
> "used to", no change logs.
>
> **Keep the sumcheck specification in step with its crate.** Any change to
> `crates/ballot-sumcheck-proof` that touches the relation, a check, an encoding, a parameter, a
> profile, a backend or a security claim updates `ballot-sumcheck-proof.tex` (and `STATEMENT.md`)
> and rebuilds `ballot-sumcheck-proof.pdf` from it in the same commit. The `.tex` and the `.pdf`
> never disagree: do not edit one without the other.

## Project overview

vocdoni-wardens is a Rust proof of concept of post-quantum threshold voting. Voters Shamir-share
each ballot field among ν wardens and seal each share in a lattice commitment; a STARK proves the
ballot well formed; the wardens publish aggregate openings that anyone checks against the public
commitments; eligibility comes from a signed census or from CSP credentials. It is not hardened,
runs without TLS and must not be used for a real election.

## Layout

| Path | What lives there |
|---|---|
| `crates/wardens-crypto` | Goldilocks field, Shamir, ML-KEM-768, SLH-DSA, ML-DSA, hashing (`hash.rs`), the lattice commitment (`lattice/`: sampler, CDT table, NTT, matrix, commit, known answers). No IO |
| `crates/wardens-protocol` | The protocol core, no IO: params and eligibility (`params.rs`), packages and envelopes (`package.rs`), admission and eligibility checks (`admission.rs`), batches and custody (`batch.rs`), ceremony, tally and counted set (`tally.rs`), freeze (`freeze.rs`) and its proofs root (`proofs.rs`), body addresses (`body.rs`), complaints (`complaint.rs`), credentials (`credential.rs`), wire types and error codes (`wire.rs`), chunked transfer, hash and signing tags (`tags.rs`) |
| `crates/wardens-hub` | The hub: HTTP API (`api.rs`, the body route in `api/bodies.rs`), body files (`bodies.rs`), warden sessions, election worker (`worker.rs`), sqlite store, scheduler, config. A library: the binary `wardens-hub` is built by `wardens-daemons` |
| `crates/wardens-node` | The warden: session, custody (`custody.rs`), body check (`bodies.rs`), fetcher (`fetch.rs`) and verified-set writer (`record.rs`), catch-up, ceremony, tally, proving budget, secrets, sqlite store. A library: the binary `warden` is built by `wardens-daemons` |
| `crates/wardens-sdk` | Organizer, voter, sequencer and verifier clients |
| `crates/csp` | The credential service provider library (conditions, issuer, store) |
| `crates/wardens-gate` | The voting app's mail and CSP service: invitations, ALTCHA challenges, credentials, limits. Binary `wardens-gate` |
| `crates/wardens-ballot` | Ballot modes, policy and `ballot_rules`, packing, witness encoding, and the native `keccak_ref.rs` and `rq_ref.rs` references that only `wardens-complaint` uses; no Plonky3 |
| `crates/wardens-circuit` | The ballot STARK: tables, statement, prover, verifier, `StarkValidator`, voter prover. `STATEMENT.md` is its exact statement |
| `crates/wardens-complaint` | The complaint proof and its `README.md` |
| `crates/ballot-sumcheck-proof` | Sumcheck-based proof of the ballot STATEMENT behind a `pcs::Pcs` trait with four hash-based backends (p3's FRI, Basefold, Ligero, WHIR), two profiles each: five Libra-masked zero-checks and the linear claims bound through U-LIN (FRI) or a collapse sumcheck (the others). Its own `STATEMENT.md` is the relation, `ballot-sumcheck-proof.tex` the full specification with `ballot-sumcheck-proof.pdf` built from it (both committed, kept in step with the code); `BENCHMARK.md` compares every backend with `wardens-circuit`. Not in `default-members` |
| `crates/ballot-proof-aggr` | Plonky3 batch-STARK aggregating the algebraic half of `ballot-sumcheck-proof`'s WHIR verifier over a chunk of ballots: `BallotRecord`s are bound as preprocessed columns through the vendored digest mode, the hashing stays native. Its own `STATEMENT.md` is the statement. Not in `default-members` |
| `crates/wardens-wasm` | The WASM ballot prover, `run.mjs` and `kat.mjs` harnesses, examples `fixture`, `native`, `verify` |
| `crates/wardens-daemons` | The only hub and warden binaries, `wardens-hub` and `warden`, with the `StarkValidator` and the complaint proofs always injected; the ballot policy comes with `CreateElection`, there are no policy directories |
| `crates/wardens-sdk-wasm` | The SDK's wasm-bindgen exports (keys, organizer, voter, verifier); the TypeScript SDK loads it |
| `crates/wardens-cli` | Binary `wardens-cli`: `verify election` (proofs checked unless `--no-proofs`) and `verify receipt` |
| `crates/wardens-sim` | Simulator and load tester. Binary `wardens-sim` |
| `crates/wardens-e2e`, `crates/wardens-e2e-verified` | End-to-end tests on real hubs and wardens |
| `packages/wardens-sdk-js`, `packages/wardens-ui`, `apps/explorer`, `apps/votingapp` | The TypeScript SDK (README, `guides/`, `llms.txt`, `pnpm docs:check`), the UI code both apps share (theme, components, hub and trust handling, the lint and TypeScript base config), the web explorer and the demo voting app (creates verified elections and casts proven ballots on a test network), a pnpm workspace. The explorer API is [SPEC.md §13.5](SPEC.md#135-explorer-api) |
| `docker/` | Images and compose files of the test network |
| `vendor/p3-goldilocks` | `p3-goldilocks` 0.8.0 minus its Poseidon files (`UPSTREAM.md`) |
| `vendor/p3-batch-stark` | `p3-batch-stark` 0.8.0 plus the quotient-degree cache of `crates/wardens-circuit/UPSTREAM-p3-batch-stark.md`, and the quotient-LDE deadlock fix and the compact openings of `0xB7` ballot proofs of its `UPSTREAM.md` (`upstream-src.diff`) |
| `scripts/` | `wasm-kat.sh`, `wasm-bench.sh`, `fields-bench.sh`, `check-vendor.sh`, `sdk-wasm-build.sh`, `no-test-hooks.sh` |

`docs/` (git-ignored) and `.delivery/` (excluded in `.git/info/exclude`) hold local notes and
plans. Never commit them.

## Setup

- The toolchain is pinned in `rust-toolchain.toml`: Rust 1.99.1 with rustfmt, clippy and the
  `wasm32-unknown-unknown` target.
- `python3` on the path for the `wardens-crypto` tests; Node 22 and the `wasm-bindgen` CLI at the
  `Cargo.lock` version for the WASM scripts:
  `cargo install wasm-bindgen-cli --locked --version "$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')"`.

## Build and test

```sh
cargo build                                     # default members only: the crates without STARKs
cargo build --release --workspace --locked      # everything
cargo test --release --workspace --locked       # every test (about 1,100 pass, 6 ignored)
cargo test --release -p <crate> --locked        # one crate
scripts/wasm-kat.sh                             # lattice known answers under wasm32 (Node)
scripts/check-vendor.sh                         # each vendored crate equals upstream plus its recorded diff
cd crates/ballot-sumcheck-proof && pdflatex ballot-sumcheck-proof.tex && pdflatex ballot-sumcheck-proof.tex
                                                # rebuild the sumcheck PDF after editing the .tex (two passes: TOC and references)
```

Gotchas:

- `default-members` in `Cargo.toml` lists the eight fast crates (`csp`, `wardens-crypto`,
  `wardens-protocol`, `wardens-node`, `wardens-hub`, `wardens-sdk`, `wardens-gate`,
  `wardens-e2e`). A plain `cargo build` or `cargo test` skips `wardens-ballot`, `-circuit`,
  `-complaint`, `-daemons`, `-sim`, `-e2e-verified`, `-wasm`, `ballot-sumcheck-proof` and
  `ballot-proof-aggr`. Use
  `--workspace` or `-p` for them.
- Proving tests need `--release`: debug builds prove slowly, and Plonky3's debug constraint checks
  panic instead of returning an error.
- The e2e and SLH-DSA-heavy tests measure real time. Debug builds, or a loaded machine, can make
  them time out; rerun in release or with fewer threads before you suspect the code.
- CI thread settings: the unit and integration job and the `wardens-e2e` job run with
  `-- --test-threads=1`, the STARK job with `-- --test-threads=2`. Match them when a timing test is
  flaky:

  ```sh
  cargo test --release --all-features --locked -p csp -p wardens-crypto -p wardens-protocol \
    -p wardens-node -p wardens-hub -p wardens-sdk -p wardens-gate -- --test-threads=1
  cargo test --release -p wardens-e2e --locked -- --test-threads=1
  cargo test --release --locked -p wardens-ballot -p wardens-circuit -p wardens-complaint \
    -p wardens-daemons -p wardens-sim -p wardens-e2e-verified -p wardens-wasm \
    -p ballot-sumcheck-proof -p ballot-proof-aggr -- --test-threads=2
  # Concurrent provers on multithreaded Plonky3 (ignored by default, about 20 s).
  cargo test --release --locked -p wardens-circuit --features parallel --test concurrent_provers \
    -- --ignored
  ```

- `ballot-sumcheck-proof.pdf` is built with `pdflatex` (TeX Live, packages `lmodern`,
  `microtype`, `booktabs`, `hyperref`, `etoolbox`). Run it twice so the table of contents and the
  cross references resolve, commit the `.tex` and the `.pdf` together, and do not commit the
  `.aux`, `.log`, `.out` or `.toc` by-products.
- `scripts/wasm-kat.sh` builds the wasm library, wraps it with `wasm-bindgen` and runs
  `crates/wardens-wasm/kat.mjs`; it fails early if the CLI version differs from `Cargo.lock`.
- Release binaries for deployment: `cargo build --release --locked -p wardens-daemons --features
  parallel`, built on its own so the e2e crates' `test-hooks` feature is not unified in.

## Lint, exactly as CI runs it

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
ael check --strict </dev/null   # the AEL spec, see "AEL spec" below
```

## Code style and invariants

- **Post-quantum only.** No elliptic curves, no pairings and no Poseidon or Poseidon2, in the
  protocol or in the proof stack. `crates/wardens-circuit/tests/lockfile.rs`
  (`no_poseidon_in_lockfile`) fails if `poseidon` appears in `Cargo.lock`, and
  `scripts/check-vendor.sh` checks both vendored crates against upstream. Check any new
  dependency's tree.
- **Constant time on secrets.** In `wardens-crypto` the field arithmetic, the NTT, the sampler's
  table scan, seed derivation, opening sums and every comparison of secret-derived values have no
  secret-dependent branch, table index or early exit (`subtle`, `ct_eq`). `Fp::pow` and
  `Fp::inverse` are variable time: give them public inputs only. Secrets are zeroized (`zeroize`,
  `Zeroizing`, `h_secret`). The STARK provers are not constant time; do not claim it.
- **Strict canonical decoders.** Decoders return a typed error (`DecodeError` in
  `wardens-protocol`) and never panic: exact length, no trailing bytes, canonical field elements,
  the current version byte only. Postcard values must re-encode to the same bytes
  (`wardens_protocol::wire::decode`; the proof decoders do the same). Proofs above 4 MiB
  (`MAX_PROOF_BYTES`) are refused before decoding, and decoding a proof may build at most
  `DECODE_MEMORY_PER_BYTE` (3) bytes per proof byte. Keep the fuzz tests (`decoders_fuzz.rs`)
  passing.
- **Fresh version bytes on any format change.** The constants live in:
  `wardens_protocol::wire::PROTOCOL_VERSION`, `wardens_protocol::params::PARAMS_VERSION`,
  `wardens_protocol::package::{PACKAGE_VERSION, ENVELOPE_VERSION}`,
  `wardens_crypto::lattice::PROFILE_ID`, `wardens_circuit::wire::PROOF_VERSION`,
  `wardens_complaint::proof::COMPLAINT_PROOF_VERSION`,
  `wardens_ballot::params::{PROOF_SUITE, RULES_ENCODING_VERSION, PARAMS_ENCODING_VERSION, POLICY_VERSION}`,
  `wardens_ballot::witness::WITNESS_VERSION`, and the database schemas
  `wardens_hub::store::HUB_SCHEMA_VERSION` and `wardens_node::store::NODE_SCHEMA_VERSION`. Update
  the table in SPEC.md "Version constants" with them.
- **Append-only error enums.** `ErrorCode` and `AdmissionError` (`wardens_protocol::wire`) travel
  as postcard variant indices: append new variants at the end, never reorder or remove one.
  `error_variant_indices_are_pinned` in `crates/wardens-protocol/tests/wire.rs` pins them.
- **Domain strings do not change.** `DOMAIN_PREFIX = "vocdoni-wardens v1 "` and every tag in
  `wardens_protocol::tags`; the lattice domains `DST_MATRIX_SEED`, `DST_MATRIX`, `DST_R` and
  `DST_KAT` in `wardens_crypto::lattice`; the seed header `0x76 0x02 0x06 i`
  (`wardens_crypto::hash::seed_header`) and the mask header `0x76 0x02 0x10 i` of the hub's stored
  ciphertexts (`wardens_crypto::hash::mask_ct`); `"vocdoni-wardens-stark v1 params"`,
  `"vocdoni-wardens-stark v1 ballot rules"` and `"vocdoni-wardens-stark v1 setup"` in the STARK
  crates, which also use the hedge tags `stark-hedge` and `ballot-hedge` of `wardens_protocol::tags`.
  A new hash or signature gets a new tag; an existing one is never reused or edited, and a retired
  one (`organizer-request/close`) stays in `tags` so it is never taken again.
- **No `unwrap` or panics on untrusted input.** Every crate has `#![forbid(unsafe_code)]`. `csp`,
  `wardens-crypto`, `wardens-protocol`, `wardens-hub`, `wardens-node` and `wardens-sdk` also
  `deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)` outside
  tests. The STARK crates do not carry that lint: never `unwrap` untrusted bytes there either, and
  keep the validator panic-free (it also catches unwinds).
- Follow the surrounding code: edition 2024, `thiserror` errors, small modules, no new
  dependency without a reason.

## Testing rules

- Every new check gets a negative test (a cheat or malformed input that the check refuses) and a
  kill test (the check turned off, showing the same input then passes, so the negative test fails
  for the right reason). For the ballot STARK, `crates/wardens-circuit/tests/statement_coverage.rs`
  enforces this for every constraint group of `STATEMENT.md`; the complaint crate does the same for
  its README groups.
- Never weaken, skip or delete a test to make a change pass. A failing test is a finding: fix the
  code, or explain why the test is wrong and change it deliberately.
- Run the tests of every crate you touch, in release for the STARK crates, plus fmt and both
  clippy runs.

## AEL spec

`.ael/` holds an [AEL](https://ael.sh) spec (KCL) of this repository: which component owns each
file, the imports each may not make, the requirements, invariants and decisions behind the risky
paths, and the tests that guard them. `ael check --strict` compares it with the code: ownership,
forbidden imports, that every bound symbol and test exists, and that none changed since
`.ael/ael.pins` was written. It does not run tests or prove prose; the test suites do that. It is a
trial: keep the spec small (boundaries and the security invariants), not a copy of SPEC.md.

Install the CLI at the release CI pins (`AEL_VERSION` in the `ael` job of
`.github/workflows/ci.yml`) with `curl -fsSL https://ael.sh | AEL_VERSION=v0.3.0 sh`, and the agent
skills with `ael skill install`.

- Before editing a file on a risky path (hub API and explorer, custody and ciphertexts, the SDK
  verifier and flow, the wasm exports, trust handling in the TypeScript SDK and explorer), run
  `ael contract <file>`: it names the owner, the forbidden dependencies, the guarantees and the
  test that guards each one. Do not break a listed guarantee; if the change needs to, say so and
  update the spec in the same PR.
- Before finishing, run `ael check --strict </dev/null`. CI runs it too. Exit 3 (`spec/readonly`)
  means you edited the committed spec: that is expected only when the task asked for it, and the
  person you work for reviews the change before it is committed.
- A new crate, package or top-level directory needs an owner: add a `Component` and its
  `impl.Bind` glob to `.ael/system.k`, with `uses`/`forbids` that match the real imports
  (`ael vet` shows the live edges).
- If you change a function or test the spec binds, `pin/needs-update` fires. Check that the claim
  still holds and the test still asserts it, then ask the person you work for before running
  `ael pin` or editing an existing claim. Commit `.ael/ael.pins` with the change and say in the PR
  which claims you re-pinned. Never re-pin, delete a binding or weaken a claim only to make the
  check pass.
- Do not commit the skill copies `ael setup` writes (`.agents/skills/`, `.claude/skills/`); `ael
  skill install` recreates them.

## Commits and pull requests

- Conventional commits, `type(scope): lowercase summary`, at most 72 characters, for example
  `fix(hub): refuse a ready from a refused warden` or `docs(spec): ...`. Types in use: `feat`,
  `fix`, `perf`, `refactor`, `test`, `docs`, `ci`, `build`, `chore`.
- No AI attribution and no `Co-Authored-By` or other trailers.
- Stage explicit paths (`git add -- <paths>`); never `git add -A` or `git add .`.
- Never commit `docs/` or `.delivery/`.
- A change to the protocol, a format, a limit, a security assumption, the trust model or a
  measured cost includes the SPEC.md update in the same commit. A change to the relation, checks,
  encodings, parameters, profiles, backends or security claims of `crates/ballot-sumcheck-proof`
  includes the updated `ballot-sumcheck-proof.tex` and the rebuilt `ballot-sumcheck-proof.pdf`.

## Licensing

- The repository is under the Business Source License 1.1 (`LICENSE`, `BUSL-1.1`). Every crate's
  manifest sets `license.workspace = true`; a new crate does the same.
- Do not change the license terms, `LICENSE` or the license fields without the owner.
- Vendored third-party code keeps its own license files: `vendor/p3-goldilocks` is MIT OR
  Apache-2.0 with `LICENSE-MIT` and `LICENSE-APACHE`. `scripts/check-vendor.sh` pins the exact list
  of vendored files, so adding or removing one there fails the check.

## Comments

- One to three lines per block. Say why, or a constraint the code cannot show; do not restate the
  code, and do not narrate history ("used to", "now", "before this change").
- To cite the specification, name the section: `(SPEC.md "Voter cap")`. Section names are stable;
  numbers are not.
- A comment must match the code: not more, not less.

## Security considerations

- Secrets: a warden's `identity.key` and its per-election seeds in `<data_dir>/secrets/` (mode
  0600), voter and organizer signing keys, KEM shared keys, shares and the randomness `r`. Never
  log them, write new ones to disk, commit them or put them in test fixtures outside test code.
  The one exception is `apps/votingapp`, a test-network demo that keeps its throwaway organizer
  and voter seeds in the browser's localStorage and says so on its pages; no other code may.
- Test-only hooks sit behind features that default builds never enable: `test-hooks` in
  `wardens-hub`, `wardens-node` and `wardens-sdk` (crash points, seed capture, tampering, skipped
  admission) and `test-complaints` in `wardens-protocol`. Keep every new hook behind them.
- Release binaries carry no test hooks and no test proof checker. CI builds `wardens-hub`, `warden`,
  `wardens-sim`, `wardens-cli` and `wardens-gate` and fails if `strings` finds any of
  `AfterCustodyOffer`, `AfterPackagesStored`, `tamper_partial`, `ignore_ceremony`, `capture_seed`,
  `skip_admission`, `open_delay`, `reopen_chunk_read`, `AfterFreezeReadys`, `AfterQueueSweep`,
  `alter_offered_ct`, `alter_offered_cd`, `tamper_catch_up_cts`, `skip_ct_check`, `hold_purge` or the test proof checker's domain string
  `wardens-test-proof-not-for-release` (`wardens_ballot::testing::DigestBoundProof`, behind the
  `testing` feature, enabled only from dev-dependencies). Add a new hook's name to that check;
  `scripts/no-test-hooks.sh --self-test` proves the check still fails on a build with the hooks on.
- The trusted warden list is local configuration, never taken from the hub. Keep it that way in
  any new client code.
- A hub creates elections only for the organizer keys of its allowlist (`--organizers`, or
  `HubConfig::organizers`). `--allow-any-organizer` is for development and tests; never make it a
  default.
- The proof provers are not constant time: run them where no timing or cache observer sits.
