# vocdoni-wardens

Post-quantum threshold voting in Rust. Each voter splits every ballot field into Shamir shares,
one per independent server (a *warden*), and seals each share in a lattice commitment that only its
warden can open. A STARK proves the ballot well formed without revealing it. After the vote each
warden publishes one sum of its shares; a threshold of sums gives the tally, every sum is checked
against the public commitments, and anyone can re-check the result. Voters are eligible through a
signed census or through credentials from a credential service provider (CSP).

The wardens also store and sign for the ballots, so the committee is the election's data
availability layer: any voting protocol can use it as a building block. [SPEC.md](SPEC.md)
specifies how it works.

> **Status: proof of concept.** It is not hardened and has not been audited. It runs on localhost
> without TLS, with a single hub and no rate limiting. Do not use it for a real election. The
> [security contract](SPEC.md#151-security-contract) and the [limits](SPEC.md#155-limits) state
> what is and is not claimed.

## Features

- Post-quantum only: ML-KEM-768, ML-DSA-65, SLH-DSA, SHAKE256, Blake3, lattice commitments over
  Goldilocks and hash-based STARKs. No elliptic curves and no Poseidon.
- Threshold tallying: fewer than θ of ν wardens learn nothing, and no ballot is ever decrypted.
- An aggregate check in every election: each published sum must open the public commitment sum.
- Verified elections: a zero-knowledge ballot STARK (Plonky3, in WASM or natively) per ballot, and
  exclusions only with a zero-knowledge complaint proof.
- Census or CSP eligibility, public weights, revotes (the ballot with the latest signed cast time
  counts) and a voter cap.
- Voter receipts: `verify_ballot_counted` answers "my ballot was counted" from public data.
- Custody: wardens store and sign for every batch, each with only its own ciphertext of each
  package (the log is public and holds none), and a restarted warden catches up and checks.
- Ingest queue: the hub answers a submission once it checked and stored the ballot (202 with one
  outcome per envelope), forms batches from its durable queue whatever the clients send, and
  clients follow each ballot to `logged`, certified from the batch's digests, or `refused`
  ([Ingest queue](SPEC.md#65-ingest-queue)).
- Election groups: a vote larger than one election (one million voters) runs as census shard
  elections on several hubs under one organizer-signed manifest; `verify group` sums the covered
  shards and names every shard and voter not covered, and a failed shard is rerun alone
  ([Election groups](SPEC.md#54-election-groups)).
- Public explorer: a JSON API on the hub, a [web explorer](#explorer) that re-checks elections and
  receipts in the browser, a [TypeScript SDK](#typescript-sdk) and a [CLI verifier](#cli).

## Getting started

### Prerequisites

- Rust 1.99.1 with the `wasm32-unknown-unknown` target, pinned in `rust-toolchain.toml`.
- Node 22 and the `wasm-bindgen` CLI at its `Cargo.lock` version, for the WASM scripts.
- `python3` on the path: the `wardens-crypto` tests run two standard-library Python scripts.
- For the explorer and the TypeScript SDK: Node 22 and pnpm (`corepack enable`). Docker, for the
  [test network](#docker-test-network).

### Build

```sh
cargo build --release -p wardens-sim -p wardens-hub -p wardens-node   # simulator, hub, warden
cargo build --release --locked -p wardens-verified --features parallel # verified-mode binaries
```

A plain `cargo build` or `cargo test` covers the nine workspace default members, the crates
without STARK proofs. The proof crates need `--workspace` or `-p`.

### Quick start

The simulator runs a whole election. This run starts a hub and five wardens as separate
processes, casts 220 ballots (200 voters, 10% of them vote again), closes the election and
verifies the result:

```sh
target/release/wardens-sim run --nu 5 --theta 3 --q 4 --nf 16 --max-value 10 \
  --voters 200 --revote 0.10 --batch 256 --mode processes \
  --work-dir target/sim/smoke --out target/sim/smoke.md
```

It prints `RESULT OK` and exits 0 only if the hub's tally equals the expected one (each voter's last
vote) and `verify_election` passes against the local trusted list. It writes a markdown report to
`--out`; `--work-dir` must be empty or absent.

## Running the simulator

`wardens-sim run` creates an election, builds and submits the ballots, closes the election, waits
for the result and writes the report. Voter keys and votes come from `--seed` (default 1); all
ballot randomness comes from the OS CSPRNG. `--mode in-process` runs the hub and the wardens as
tasks of the simulator process; `--mode processes` spawns `target/release/wardens-hub` and
`target/release/warden` (`--hub-bin`, `--warden-bin`). `--ack-timeout-secs` (default 120) and
`--partial-grace-secs` (default 2) set the hub's timers. The report gives the package size, the
warden open time (a `check_share` micro-benchmark on 1,000 packages, plus `WardenHandle::metrics`
in in-process mode), one `check_aggregate`, the machine details and the database sizes. The quick
start with `--voters 10000 --mode in-process` and a new `--work-dir` measures a larger election.

The simulator runs census elections only. CSP mode runs in `crates/wardens-e2e/tests/e2e/csp.rs`
and `verified_csp_weighted_voters` in `crates/wardens-e2e-verified`.

`wardens-sim stress` starts the hub and N wardens as processes and runs K elections in parallel,
each with its own committee (ν of the N wardens), voters, revotes and concurrent submitters, through
the ceremony, submission, close and tally, and checks every result with `verify_election`. The
report gives throughput, per-batch latency percentiles, close times, and CPU, memory and database
size per process. `--sdk-retry` submits through the stock SDK `Sequencer` and its default
`RetryPolicy`; `--fault` injects warden and hub kills.

```sh
target/release/wardens-sim stress --wardens 8 --elections 8 --nu 5 --theta 3 --q 4 --nf 16 \
  --voters 5000 --revote 0.2 --work-dir target/stress/b8 --out target/stress/b8.md
```

[Sizing under load](SPEC.md#134-sizing-under-load) explains the throughput limits.

## Running the hub and wardens by hand

The hub reads a registry file and each warden reads a trusted list, both one warden per line:
`<SLH-DSA public key hex> <display name>`. The registry only tells the hub which wardens may
connect; the trusted list is the trust anchor of wardens and SDK clients, so keep them separate.

The hub also needs to know who may create elections. `--organizers <file>` takes one hex ML-DSA-65
organizer public key per line (`#` starts a comment); `--allow-any-organizer` lets any key create
elections and is for development and tests only. Without either the hub runs but refuses every
election. The demo below uses `--allow-any-organizer`, since the SDK example makes a fresh organizer
key.

```sh
D=/tmp/wardens-demo; mkdir -p $D
for i in 1 2 3; do
  target/release/warden keygen --data-dir $D/w$i     # creates identity.key, prints the public key
done | awk '{print $1" warden-"NR}' > $D/trusted.txt
cp $D/trusted.txt $D/registry.txt

target/release/wardens-hub --listen 127.0.0.1:8700 --data-dir $D/hub --registry $D/registry.txt \
  --allow-any-organizer &    # production: --organizers organizers.txt
for i in 1 2 3; do
  target/release/warden run --data-dir $D/w$i --hub http://127.0.0.1:8700 --trusted $D/trusted.txt &
done
curl http://127.0.0.1:8700/v1/health
```

Both binaries stop gracefully on SIGINT or SIGTERM. The hub's timers, queue limits, organizer
allowlist and live-election caps (`--max-live-elections-per-organizer`, default 16, and
`--max-live-elections`, default 1,000) are flags (`wardens-hub --help`,
[Election states](SPEC.md#24-election-states), [Limits](SPEC.md#155-limits)). Elections are created
through [the Rust SDK](#using-the-sdk) or the [TypeScript SDK](#typescript-sdk); the only CLI,
[`wardens-cli`](#cli), verifies. A binary refuses a database schema it does not know and never
replaces it; never replace a warden or its database while an election it serves is live
([versions](SPEC.md#132-signals-timeouts-and-versions)). This hub migrates a database of schema 16
to 20 to schema 21 on start (19 to 20 moves queued and held ballots into bodies, a progress line
per 64 MiB; 20 to 21 adds two empty tables and reads the election descriptions only), and this
warden a schema 14 or 15 one to 16 (`warden check-upgrade --data-dir ...` shows what a start would
do). The previous hub release cannot open schema 21: stop the hub and run `wardens-hub
--downgrade-schema 20 --data-dir ...`, refused while the file holds a group object; after it a
shard's hub no longer gates ballots, closes or results by group. Schema 20 goes back to 19 with
`--downgrade-schema 19`, refused while a live election holds a ballot (roll forward instead); 19
goes back to 18
the same way, and 18 to 17 once the ingest queue is empty. A warden goes back one schema at a
time with `warden downgrade-schema --data-dir ...`, stopped; never replace its `warden.db`. The
hub, every warden, the SDKs and the web apps speak protocol 11 together. Upgrade only while no
election is in `KeyCeremony`, `Closing` or `Tallying` and none is within `tally_deadline` of its
`end`; then stop the hub, upgrade every warden, start the hub, and deploy the web apps.
Before a hub rollout, run `wardens-hub --check-upgrade --data-dir ...` (stopped) to see the
migration ahead. A starting hub listens at once: `/v1/health` answers 200 with
`"status":"starting"` or `"migrating"` and the current step (rows done and total where known)
while every other route answers 503 `Unavailable`, so a health check on any 200 survives a long
migration; `{"status":"ok"}` means ready. The hub logs the step every 10 s.
The hub's data directory holds the delivery ciphertexts of live elections, which are private: the
hub creates it with mode 0700, sets an existing one to 0700 and refuses to start if it cannot. Do
not share it with other local users ([Secrets and backups](SPEC.md#154-secrets-and-backups)).

Browsers read the hub only if its operator allows their origin, and write to it only if the
operator allows that too. The flags are repeatable and take `*` or a bare `http(s)://host[:port]`;
without them the hub sends no CORS header at all:

| Flag | Effect |
|---|---|
| `--cors-origin <origin\|*>` | Pages of that origin may read the `GET` routes, the [explorer API](#explorer) included |
| `--cors-write-origin <origin\|*>` | Pages of that origin may call the `POST` routes (create, close, submit); the warden WebSocket never carries CORS headers |
| `--heavy-reads N` | Census, log and batch responses served at once (default 4, at least 1); `N / 2` of the seats are kept for requests without an `Origin` header, so browser pages cannot take them. Best effort, not a security boundary |

[Explorer API](SPEC.md#135-explorer-api) has the CORS rules. `wardens-hub-verified` takes the same
flags.

### Retention, disk space and metrics

Once an election ends the hub keeps only what an audit needs, and wardens and the gate keep
almost nothing of it ([Retention](SPEC.md#137-retention)): the hub purges refusals, the quarantine
and other operational rows right after the result, wardens delete their copies after destroying
the seed, and the gate drops bindings and mail counters. Nothing is kept for a grace period.
Databases created by this release give the freed space back on their own. Run the one-off
rewrite once on files created by an earlier release, each process stopped:

```sh
wardens-hub --data-dir $D/hub --vacuum      # every election finished or failed; also a verified hub's
warden vacuum --data-dir $D/w1              # no election may still hold a seed; one warden at a time
```

Each needs free space of twice the file. `GET /explorer/v1/metrics` reports per batch the phase
times and per warden the time each custody offer waited and took to write, and the hub logs a
summary every minute. Timers worth knowing at scale: `--straggler-grace-ms` (1,000) bounds the
wait for slower wardens after a custody quorum, `--partial-grace-secs` (60) the wait for the
remaining partial sums, and `--close-guard-secs` (300) / `--close-guard-floor` (20 ballots/s)
start refusing ballots near the end that could not be logged before the close drain ends.

## Running a verified deployment

`wardens-hub-verified` and `warden-verified` (crate `wardens-verified`) run like the stock hub and
warden, with the ballot STARK validator and the complaint proofs always injected, and serve
verified elections only. Build them on their own, as under [Build](#build), so no test-only
feature is unified in. Each election needs its ballot policy, an unsigned file
`<election id hex>.policy` that the organizer writes with
`wardens_verified::policy::write_policy(dir, &policy)` and installs in the policy directory of
the hub and of every warden before creating the election. No CLI builds one: the Rust API writes
it, and the TypeScript SDK hands its bytes to an `installPolicy` hook.

```sh
D=/tmp/wardens-verified-demo; mkdir -p $D
for i in 1 2 3; do target/release/warden-verified keygen --data-dir $D/w$i; done \
  | awk '{print $1" warden-"NR}' > $D/trusted.txt     # `<slh_pk hex> <name>` per line
cp $D/trusted.txt $D/registry.txt                     # the hub registry, same format
echo "<organizer ML-DSA-65 public key hex>" > $D/organizers.txt  # who may create elections

target/release/wardens-hub-verified --listen 127.0.0.1:8700 --data-dir $D/hub \
  --registry $D/registry.txt --organizers $D/organizers.txt --policy-dir $D/hub/policies \
  --ready-deadline-secs 1800 --tally-deadline-secs 3600 &
for i in 1 2 3; do
  target/release/warden-verified run --data-dir $D/w$i --hub http://127.0.0.1:8700 \
    --trusted $D/trusted.txt --policy-dir $D/w$i/policies --proving-slots 4 &
done
# per election, before CreateElection: install the organizer's policy file everywhere
for d in $D/hub/policies $D/w1/policies $D/w2/policies $D/w3/policies; do
  cp <election id hex>.policy $d/
done
target/release/warden-verified policy --file <election id hex>.policy  # what the policy commits to
```

`crates/wardens-verified/tests/smoke.rs` runs one verified election on these entry points.
[Verified binaries](SPEC.md#133-verified-binaries-and-policy-files) lists the extra flags and policy
rules; size `--proving-slots` and the deadlines from [The residual](SPEC.md#105-the-residual). The
tally deadline can be extended by the organizer up to 24 h after the close or the end, a protocol
constant (`MAX_TALLY_DEADLINE`) that the hub and the wardens share, so neither has a flag for it.

## CSP credentials and CSP elections

There is no CSP command or service: the `csp` crate is a library that you wrap in your own HTTP
layer. It issues a credential (an ML-DSA-65 signature over the election id, the voter id and the
weight) after a `Condition` passes: `Allowlist`, `EmailOtp`, `Passwords` or your own.

```rust
use csp::{Allowlist, CspSigningKey, Issuer, MemoryStore};
use wardens_protocol::credential::Credential;

let eid = [1u8; 32];
let voter_id = [2u8; 32];
let list = Allowlist::from_csv(eid, "alice@example.org,7\n")?;
let issuer = Issuer::new(CspSigningKey::from_seed(&[9u8; 32]), MemoryStore::new());
let max_voters = Some(1000);
let cred: Credential =
    issuer.issue(&list, &eid, &"alice@example.org".to_string(), &voter_id, max_voters)?;
let weight = cred.verify(&issuer.public_key(), &eid, &voter_id)?;
assert_eq!(weight, 7);
```

The example trusts the identifier it is given; in a service it must come from your own
authentication, never from the request body. `MemoryStore` is not durable. The organizer calls
`Organizer::create_csp_election(spec, csp_pk, max_voters, &trusted)`; an unverified ballot uses
`Voter::build_csp_ballot`, a verified one `wardens_circuit::voter::build_ballot` at its weight.
[Credentials (CSP)](SPEC.md#12-credentials-csp) gives the format, the rules and the caveats.

## Running the gate

`wardens-gate` mails voting links for e-mail elections and issues CSP credentials behind a
proof-of-work challenge for open ones, for one hub ([Gate](SPEC.md#127-gate)):

```sh
RESEND_API_KEY=... MAIL_FROM='Votes <votes@example.org>' MAIL_ABUSE_CONTACT=abuse@example.org \
  target/release/wardens-gate --listen 0.0.0.0:8095 --hub http://127.0.0.1:8700 \
    --vote-url https://vote.example.org --cors-origin https://vote.example.org --data-dir ./gate
```

Without the Resend variables it sends no mail; `--mail-outbox <dir>` writes each mail to a file
instead, for tests, and is refused without `--dev`. After an election's end the gate deletes its
bindings and mail counters once the hub reports it finished or failed, and in any case 24 h after
the end. `--public-hub <url>` is the hub URL `/config` reports (default `--hub`), for a
gate that reaches the hub by a private name. Behind a proxy, `--client-ip-header <name>` keys the limits on that header's
last value; the gate must then be reachable through that proxy only. Back up `csp.seed` in the
data directory: an open election pins the gate's key in its params. The caps are flags
(`wardens-gate --help`). Invitations are limited per election, per address, per day and per month,
and every route per client address.

## Using the SDK

`wardens-sdk` holds the organizer, voter, sequencer and auditor clients (the
[TypeScript SDK](#typescript-sdk) has the same flows). Every client checks what
the hub returns against a locally loaded trusted list. A census election against the hub above:

```rust
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use wardens_crypto::{UserSigningKey, os_rng};
use wardens_protocol::params::CensusEntry;
use wardens_sdk::{
    ElectionSpec, Fate, HubClient, Organizer, RetryPolicy, Sequencer, Voter,
    fetch_verified_key_set, load_trusted_wardens, verify_election,
};

async fn election(trusted_file: &str) -> Result<(), Box<dyn std::error::Error>> {
    let trusted = load_trusted_wardens(trusted_file.as_ref())?;
    let client = HubClient::new("http://127.0.0.1:8700", Duration::from_secs(60))?;

    // Organizer: a census of one voter of weight 1, three wardens, threshold two.
    let voter = Voter::new(UserSigningKey::generate(&mut os_rng()));
    let organizer = Organizer::new(UserSigningKey::generate(&mut os_rng()), client.clone());
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let spec = ElectionSpec {
        nu: 3, theta: 2, quorum_q: 2, num_fields: 2, max_value: 1,
        start: now - 10, end: now + 3600,
        allow_theta_one: false, verified: false, ballot_rules: [0; 32], committee: None,
    };
    let census = vec![CensusEntry::unit(voter.voter_id())];
    let id = organizer.create_election(spec, census, &trusted).await?.election_id;
    organizer.wait_ready(&id, &trusted, Duration::from_secs(60)).await?;

    // Voter: check the key set against the local trusted list, build and queue a ballot, then
    // wait until it is logged and certified.
    let keys = fetch_verified_key_set(&client, &id, &trusted).await?;
    let ballot = voter.build_ballot(&keys, &[1, 0])?;
    let sequencer = Sequencer::new(client.clone(), trusted.clone());
    let fates = sequencer
        .submit_and_wait(&keys, vec![ballot], RetryPolicy::default(), Duration::from_secs(60))
        .await?;
    assert!(matches!(fates[0], Fate::Logged { .. }));

    // Close, wait for the tally, then audit it as anyone could.
    organizer.close(&id).await?;
    organizer.wait_result(&id, Duration::from_secs(120)).await?;
    let outcome = verify_election(&client, &id, &trusted).await?;
    println!("{:?} {:?}", outcome.state, outcome.tally); // Finished [1, 0]
    Ok(())
}
```

A voter that submits its own ballot can call `voter.cast(&client, &keys, &[1, 0])` (or
`cast_ballot` with its own builder, as a verified voter does): the hub refuses a ballot cast before
the voter's latest logged, held or queued one (`CastAtBehind { min }`, a device clock behind the
earlier ballot), and these sign it once more at `max(clock, min)` and submit it. Both return once
the hub stored the ballot (`Cast`); `wait_logged` follows it until it is logged and certified. A sequencer cannot re-sign;
it returns the refusal, and `SdkError::cast_at_behind` reads the bound.

Verified elections use `verify_verified_election` and, for a voter's receipt,
`verify_ballot_counted_online` (or `verify_ballot_counted` on fetched data);
`crates/wardens-e2e-verified/tests/verified.rs` shows the whole flow. The online verifiers run their
CPU-heavy steps under `tokio::task::block_in_place`, so call them on a multi-thread Tokio runtime
(`#[tokio::main]` is one); on a current-thread runtime they block it while they verify.

## Published images

`.github/workflows/images.yml` publishes `ghcr.io/vocdoni/wardens` (hub, warden and CLI binaries),
`ghcr.io/vocdoni/wardens-explorer` and `ghcr.io/vocdoni/wardens-votingapp` on every push to
`main`, tagged `latest` and `sha-<commit>`. A deployment can track `latest` to follow `main`, or
pin a `sha-` tag. The explorer image also serves trusted-wardens lists given as
`EXPLORER_TRUSTED_LIST_<NAME>` variables at `/trusted/<name>.txt`, for hosts without a shared
volume; the voting app image does the same with `VOTINGAPP_TRUSTED_LIST_<NAME>`.

Against a running stock hub, `node scripts/testnet-smoke.mjs <hub url> <trusted list>` runs one
census election through the TypeScript SDK and checks the verified result, and
`node scripts/testnet-populate.mjs <hub url> <trusted list> <out dir>` fills it with elections of
different shapes.

## TypeScript SDK

`@vocdoni/wardens-sdk` (`packages/wardens-sdk-js`) is the TypeScript counterpart of the Rust SDK,
for Node 22 and browsers. The protocol's Rust code runs inside it as WebAssembly, so it creates
and closes elections, casts ballots, issues CSP credentials and verifies elections and receipts
without a second implementation. It is not published yet; build it from this repository:

```sh
pnpm install
scripts/sdk-wasm-build.sh production      # the .wasm and its glue, into packages/wardens-sdk-js/wasm
pnpm --filter @vocdoni/wardens-sdk build
```

```ts
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl: 'http://localhost:8700', trustedWardens });
await sdk.init();
const report = await sdk.verifyElection(electionId);
console.log(report.verdict, report.tally);
```

Every check runs against a trusted-wardens list that you supply, and what the hub merely reports
is labelled as such. The [SDK README](packages/wardens-sdk-js/README.md) has the quick start, and
its guides cover [trust](packages/wardens-sdk-js/guides/trust.md),
[organizing](packages/wardens-sdk-js/guides/organizer.md) (with policy installation for verified
elections), [voting](packages/wardens-sdk-js/guides/voting.md),
[verifying](packages/wardens-sdk-js/guides/verify.md) and
[errors](packages/wardens-sdk-js/guides/errors.md). [SPEC.md](SPEC.md#typescript-sdk) states its
limits.

## CLI

`wardens-cli` verifies natively, with the code the SDK runs in WebAssembly and none of the
browser's size limits. It is the check to use for a large election and for an independent run.
It reaches HTTPS hubs with the system's CA roots (`ca-certificates` on Debian), which its TLS
client needs even for a plain-HTTP hub.

```sh
cargo build --release --locked -p wardens-cli
target/release/wardens-cli verify election --hub http://127.0.0.1:8700 --trusted $D/trusted.txt \
  --election <election id hex> [--proofs]
target/release/wardens-cli verify receipt --hub http://127.0.0.1:8700 --trusted $D/trusted.txt \
  --receipt receipt.json   # or --code <the 130-character verification code>
target/release/wardens-cli verify group --hub https://hub.example --trusted $D/trusted.txt \
  --group <group id hex> --manifest-digest <the published manifest digest hex>
```

A national vote runs as a group of shard elections ([Election groups](SPEC.md#54-election-groups)):
`verify group` checks every shard against the manifest digest the organizer published, sums the
covered tallies and names every shard and voter it could not count; `watch group`, run from
before `start`, records any shard closed early.

`--trusted` is the trusted list of [Running the hub and wardens by hand](#running-the-hub-and-wardens-by-hand);
`receipt.json` is `{"electionId", "pkgDigest", "paramsHex"}`, as `castBallot` returns it, and
`--code` takes the [verification code](SPEC.md#46-verification-code) instead. The report
is printed as JSON, and the exit code is 0 for `verified` (for a receipt: verified and counted), 1
for `refuted`, 3 for a verified check whose receipt is not counted, and 2 for anything else. A
receipt whose params are not the election's signed params is `incomplete` (2), never `refuted`:
receipts are unsigned. `--proofs` also checks every ballot proof of a verified election. The CLI has no command
to create elections, vote or issue credentials: use the SDKs.

## Explorer

`apps/explorer` is a web app that browses a hub (a dashboard, elections with their results by
question, participation, committee, log and technical tabs, and wardens) and
re-checks what it shows in the browser: a whole election or one ballot receipt, with the verifier
compiled to WebAssembly. "Check your vote" (`/verify#<code>`) takes the 130-character verification
code a voter receives. A finished election is checked as its page opens when the download is small
(`?check=manual` turns that off), and `?hub=<url>` names a hub of the configured list. Lists and figures are labelled as reported by the hub; a verdict comes only
from the verifier, against a trusted-wardens list that the reader supplies. See
[apps/explorer/README.md](apps/explorer/README.md) for the trust rules and development.

It reads the hub's JSON API under `/explorer/v1` ([Explorer API](SPEC.md#135-explorer-api)), served
by stock and verified hubs. The OpenAPI document is at `/explorer/v1/openapi.json` and committed as
`apps/explorer/openapi.json`. A hub serves a browser only with `--cors-origin`.

```sh
pnpm install
scripts/sdk-wasm-build.sh production          # needs cargo and wasm-bindgen-cli (the script names the version)
pnpm --filter @vocdoni/wardens-sdk build      # the explorer imports the SDK's dist/
cd apps/explorer
pnpm dev:mock                                 # http://localhost:3000 with mock hubs, no hub needed
VITE_HUB_URL=http://localhost:8700 pnpm dev   # against a real hub started with --cors-origin '*'
```

### Voting app

`apps/votingapp` is a demo for a test network. An organizer writes a titled vote (a description and
up to 8 questions, single choice, multiple choice or ranked) on `/new`, chooses who can vote and
shares it from `/manage/<id>`; each voter opens `/vote/<id>`, votes, receives a verification code
and can change the vote until it closes. There are three access modes: personal links, e-mail
invitations sent by the [gate](#running-the-gate), and an open link that asks for a robot check and
a CSP credential. The description (title, questions, options) is bound to the election id and
stored on the hub. The page checks a finished vote's results by itself and says so. A stock
election does not prove its ballots valid, e-mail mode shows every voter's key to the organizer's
browser, the gate and the mail provider, and open mode is for informal polls. The app is built on
the same SDK and shares the explorer's theme, components and hub and trust handling
(`packages/wardens-ui`); it keeps its throwaway keys in the browser's storage and is not for a
real election. The hub needs `--cors-origin` and `--cors-write-origin` for the page's origin. See
[apps/votingapp/README.md](apps/votingapp/README.md).

```sh
cd apps/votingapp
VITE_HUB_URL=http://localhost:8700 VITE_EXPLORER_URL=http://localhost:8080 pnpm dev   # http://localhost:3001
```

## Docker test network

`docker/` holds three Dockerfiles (`wardens.Dockerfile` for every Rust binary,
`webapp.Dockerfile` for either web app behind nginx, chosen with `--build-arg APP=explorer` or
`APP=votingapp`, and `e2e.Dockerfile` for the SDK and browser tests) and compose files:

| File | Runs |
|---|---|
| `docker/compose.hub.yml` | One hub and the explorer. Needs `REGISTRY_FILE` and `ORGANIZERS_FILE`; `HUB_BIN=wardens-hub-verified` selects a verified hub |
| `docker/compose.wardens.yml` | Three wardens against an existing hub (`HUB_URL`, `TRUSTED_FILE`); `docker compose -f docker/compose.wardens.yml --profile keygen run --rm keygen-1` (and `-2`, `-3`) prints a warden's public key and needs neither variable |
| `docker/compose.testnet.yml` | A whole network of throwaway keys: a stock hub (8700) and a verified hub (8701), three wardens each, the explorer (8080) and the voting app (8090), both with the two hubs preset, and the stock hub's gate (8095), which writes its mail to the `gate-outbox` volume |

```sh
docker compose -f docker/compose.testnet.yml up -d --wait
# stock hub  http://localhost:8700   verified hub  http://localhost:8701
# explorer   http://localhost:8080   voting app    http://localhost:8090   gate  http://localhost:8095
# the trusted lists: http://localhost:8080/trusted/stock.txt and /trusted/verified.txt
docker compose -f docker/compose.testnet.yml down -v
```

The two apps' presets are URLs for the browser. From another machine set `PUBLIC_HOST` to the
address that machine reaches the server by, and `EXPLORER_PORT` or `VOTINGAPP_PORT` if 8080 or
8090 is taken:
`PUBLIC_HOST=192.0.2.10 EXPLORER_PORT=8081 docker compose -f docker/compose.testnet.yml up -d --wait`.

The test network starts its hubs with `--allow-any-organizer`, `--cors-origin '*'` and
`--cors-write-origin '*'`, and has no TLS. Use it for development and tests only: a real
deployment lists its organizers, names its origins, terminates TLS and rate-limits in front of the
hub ([Limits](SPEC.md#155-limits)). The image runs as user 10001 and holds no test hooks
(`scripts/no-test-hooks.sh` checks the binaries during the build). The first build compiles the
whole workspace and the WebAssembly verifier, which takes a while.

`docker/e2e.sh` is the end-to-end test that CI runs (job `docker-e2e`). It builds the three images,
starts the network and runs the compose profile `e2e`:

- `e2e-check` runs the SDK's e2e suite (`packages/wardens-sdk-js/test/e2e`) from the built package:
  a verified census election with a revote and a voter in Chromium, a stock CSP election with a
  recast, verified results and receipts, the JSON API, a scan of every `/explorer/v1` route for
  the ballots' delivery ciphertexts, tampered hub answers that must be refuted, and the same checks
  through the native `wardens-cli`;
- `e2e-explorer` runs the explorer's Playwright suite against the explorer on that data, in strict
  mode (a skipped test fails the run). Its container uses host networking (`network_mode: host`),
  so the browser reaches the hubs at the same `localhost` URLs as the explorer's presets. On Docker
  Desktop (macOS, Windows) host networking must be enabled in its settings, or this step cannot
  reach the hubs;
- `e2e-gate` then runs, on the stock hub, an election in each access mode (links, e-mail through
  the gate's outbox, open with gate credentials) with a revote, its results read by question and
  its receipts checked by verification code (`packages/wardens-sdk-js/test/e2e/gate.test.ts`);
- `e2e-votingapp` runs the voting app's Playwright suite (`apps/votingapp/e2e`), strict too: each
  access mode from the editor to the result, with a revote and an accessibility check (axe-core)
  of each page, and
- `e2e-explorer-described` runs the explorer's `described` project on the three elections the
  voting app's suite made, one per access mode: their titles, verification codes, the result
  block, participation, the committee and the glossary, with the same axe check.

```sh
EXPLORER_PORT=8080 docker/e2e.sh   # ports 8700, 8701 and EXPLORER_PORT must be free
```

It removes the network and its volumes when it ends, exits with the first failing step's status
and copies the results (`demo.json`, receipts, the Playwright report; the logs on failure) to
`E2E_OUT_DIR` (default `./e2e-out`).

## Tests and benchmarks

```sh
cargo test --release --all-features                         # fast crates, wardens end to end included
cargo test --release --workspace                            # every test; proving tests need release
cargo test --release -p wardens-e2e-verified -- --nocapture # verified end to end, with its timings
cargo test -p wardens-sim                                   # the simulator's five unit tests
scripts/wasm-kat.sh                                         # lattice known answers under wasm32
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
scripts/wasm-bench.sh ballot 3        # ballot prove time in WASM and natively, 3 runs
# full form: [WASM_BENCH_REPORT_ONLY=1] scripts/wasm-bench.sh ballot [runs] [nu] [theta] [n] [config]
scripts/fields-bench.sh <out.jsonl> <nu:theta:n:config>...   # proof cost per ballot shape
cargo test --release -p wardens-e2e-verified --test bench -- --ignored --nocapture  # close to result
crates/wardens-complaint/scripts/bench.sh                    # complaint proofs (complaint-bench)
```

The end-to-end tests start real hubs and wardens, so a full run takes several minutes. Debug
builds prove slowly and their constraint checks panic instead of returning an error: run the STARK
tests in release. CI (`.github/workflows/ci.yml`) runs lint, the unit and integration tests, the
end-to-end tests, the STARK and verified-mode tests, a release build with a simulator smoke run,
and the wasm32 build with its known answers.

`scripts/wasm-bench.sh` fails if the cold WASM call takes more than 15 s, the proof exceeds 4 MiB
(`MAX_PROOF_BYTES`, the cap the hub and the wardens enforce) or the WASM memory exceeds 1 GiB
(`WASM_BENCH_REPORT_ONLY=1` reports instead); it prints the memory.
[Costs and benchmarks](SPEC.md#14-costs-and-benchmarks) has the measured numbers, which
BENCHMARK.md refreshes.

## Crates

| Crate | What it is |
|---|---|
| `wardens-crypto` | Field, Shamir, lattice commitment, ML-KEM, SHAKE256 seeds, Blake3 and signature wrappers; no IO |
| `wardens-protocol` | Encodings, params, eligibility, credentials, packages, batches, tally, complaints, wire types; no IO |
| `wardens-hub` | The hub: HTTP API, warden sessions, sqlite batch log, election state machine (binary `wardens-hub`) |
| `wardens-node` | The warden daemon: custody, catch-up, tally, secret destruction (binary `warden`) |
| `wardens-sdk` | Organizer, voter, sequencer and verifier clients |
| `csp` | Credential service provider library |
| `wardens-gate` | The voting app's invitation mailer and challenge-gated CSP (binary `wardens-gate`) |
| `wardens-sim` | Election simulator and load tester (binary `wardens-sim`) |
| `wardens-e2e` | End-to-end tests over real sockets |
| `wardens-ballot` | Ballot modes, policy, packing and witness encoding, without Plonky3 |
| `wardens-circuit` | The ballot STARK, its validator and the voter's prover ([STATEMENT.md](crates/wardens-circuit/STATEMENT.md)) |
| `wardens-complaint` | The complaint proof ([README](crates/wardens-complaint/README.md), binary `complaint-bench`) |
| `wardens-wasm` | The WASM ballot prover and its Node harnesses |
| `wardens-verified` | The verified-mode binaries `wardens-hub-verified` and `warden-verified` |
| `wardens-sdk-wasm` | The SDK's WebAssembly and native exports: keys, organizer and voter operations, the whole-election and receipt verifier |
| `wardens-cli` | `wardens-cli verify election`, `verify receipt`, `verify group` and `watch group` |
| `wardens-e2e-verified` | End-to-end tests of verified elections |

The JavaScript side is a pnpm workspace: `packages/wardens-sdk-js` (the [TypeScript SDK](#typescript-sdk)),
`packages/wardens-ui` (the theme, components and hub and trust handling both web apps import, as
TypeScript source), `apps/explorer` (the [explorer](#explorer)) and `apps/votingapp` (the
[voting app](#voting-app)).

`vendor/p3-goldilocks` is `p3-goldilocks` 0.8.0 without its Poseidon files, and
`vendor/p3-batch-stark` is `p3-batch-stark` 0.8.0 with a patch that caches each instance's quotient
degree at setup; `scripts/check-vendor.sh` checks both against upstream.

## Documentation

- [SPEC.md](SPEC.md): protocol, formats, proofs, costs, [trust and limits](SPEC.md#15-trust-model-and-limits),
  the [explorer API](SPEC.md#135-explorer-api).
- [SDK README](packages/wardens-sdk-js/README.md) and its guides: the TypeScript SDK.
- [apps/explorer/README.md](apps/explorer/README.md): the web explorer.
- [apps/votingapp/README.md](apps/votingapp/README.md): the demo voting app of the test network.
- [COMPARISON.md](COMPARISON.md): comparison with the published post-quantum voting protocols
  and a weighted scorecard.
- [STATEMENT.md](crates/wardens-circuit/STATEMENT.md): the exact ballot STARK statement.
- [AGENTS.md](AGENTS.md): the rules for changing the code.

## Contributing

Read [AGENTS.md](AGENTS.md) first: the build and test commands, the invariants and the commit
conventions. A change to the protocol, a format, a limit, a security assumption or a measured cost
updates [SPEC.md](SPEC.md) in the same commit. Run fmt, clippy and the tests you affect first.

## License

Source-available under the Business Source License 1.1 ([LICENSE](LICENSE)); BUSL-1.1 is not an
OSI open source license. You may copy, modify and redistribute the code and use it outside
production: development, testing, research, audits, evaluation and demos. Production use, such as
running real elections, needs a commercial license from Synergize S.L. (hello@synergize.dev) until
the Change Date. Each version converts to AGPL-3.0-or-later on its Change Date, at most four years
after publication (2030-12-09 for this version). `vendor/p3-goldilocks` and `vendor/p3-batch-stark`
keep their own license, MIT OR Apache-2.0.
