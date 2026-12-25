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
- Verified elections only: a zero-knowledge ballot STARK (Plonky3, in WASM or natively) on every
  ballot, and exclusions only with a zero-knowledge complaint proof.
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
cargo build --release --locked -p wardens-daemons --features parallel  # hub `wardens-hub`, warden `warden`
cargo build --release --locked -p wardens-sim                          # simulator
```

A plain `cargo build` or `cargo test` covers the eight workspace default members, the crates
without STARK proofs. The proof crates need `--workspace` or `-p`.

### Quick start

The simulator runs a whole election. This run starts a hub and five wardens as separate
processes, casts 110 ballots (100 voters, 10% of them vote again) with real ballot proofs, closes
the election and verifies the result:

```sh
target/release/wardens-sim run --nu 5 --theta 3 --q 4 --ballot yesno:8 \
  --voters 100 --revote 0.10 --batch 64 --mode processes \
  --work-dir target/sim/smoke --out target/sim/smoke.md
```

It prints `RESULT OK` and exits 0 only if the hub's tally equals the expected one (each voter's last
vote) and the verification (ballot proofs included) passes against the local trusted list.
`--ballot` names a ballot layout and its size ([Election metadata](SPEC.md#45-election-metadata)):
`yesno:8` is eight statements. It writes a markdown report to
`--out`; `--work-dir` must be empty or absent.

## Running the simulator

`wardens-sim run` creates an election, builds and submits the ballots, closes the election, waits
for the result and writes the report. Voter keys and votes come from `--seed` (default 1); all
ballot randomness comes from the OS CSPRNG. `--mode in-process` runs the hub and the wardens as
tasks of the simulator process; `--mode processes` spawns `target/release/wardens-hub` and
`target/release/warden` (`--hub-bin`, `--warden-bin`, both built from `wardens-daemons`). `--ack-timeout-secs` (default
120) sets the hub's custody timer. The report gives the package size, the
warden open time (a `check_share` micro-benchmark on 1,000 packages, plus `WardenHandle::metrics`
in in-process mode), one `check_aggregate`, the machine details and the database sizes. The quick
start with `--voters 1000 --mode in-process` and a new `--work-dir` measures a larger election;
every ballot is proven, so the time grows with the voters.

The simulator runs census elections only. CSP mode runs in `crates/wardens-e2e/tests/e2e/csp.rs`
and `verified_csp_weighted_voters` in `crates/wardens-e2e-verified`.

`wardens-sim stress` starts the hub and N wardens as processes and runs K elections in parallel,
each with its own committee (ν of the N wardens), voters, revotes and concurrent submitters, through
the ceremony, submission, close and tally, and checks every result with the verifier. The
report gives throughput, per-batch latency percentiles, close times, and CPU, memory and database
size per process. `--sdk-retry` submits through the SDK `Sequencer` and its default
`RetryPolicy`; `--fault` injects warden and hub kills.

```sh
target/release/wardens-sim stress --wardens 8 --elections 8 --nu 5 --theta 3 --q 4 --ballot yesno:8 \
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
to 23 to schema 24 on start (19 to 20 moves queued and held ballots into bodies, a progress line
per 64 MiB; 22 adds the policy table and drops the report-based tally's one table,
`exclusion_reports`; 23 moves every ballot body into its own file, 64 MiB a transaction, and
re-encodes the stored freezes without `proofs_root`; 24 adds a key per election under which its
delivery ciphertexts are stored), and this warden a schema 14 to 17 one to 18
(each package's body address and the verified set). Both refuse to start (the hub from schema 16 to
22 only: 23 to 24 keeps live elections, their ciphertexts unencrypted), naming the first
election and their count, while the file holds an election that is not finished or one without
the verified flag: finish them with the previous build or wipe the data directory
(`wardens-hub --check-upgrade` and `warden check-upgrade --data-dir ...` show the same refusal
without changing the file). Schema 24 goes back to 23 (`wardens-hub --downgrade-schema 23`) while no
live election created at 24 holds a ciphertext, and 23 to 22 only while no election was created at 23
(`wardens-hub --downgrade-schema 22`), and a warden's 18 to 17 while no election is live
(`warden downgrade-schema 17`, [Rollback](SPEC.md#65-ingest-queue)); 22 and 17 do not go back.
The previous hub release cannot open schema 24; older steps are in
[versions](SPEC.md#132-signals-timeouts-and-versions). Never replace a warden's `warden.db`. The
hub, every warden, the SDKs and the web apps speak protocol 14 together. Upgrade only while no
election is in `KeyCeremony`, `Closing` or `Tallying` and none is within `tally_deadline` of its
`end`; then stop the hub, upgrade every warden, start the hub, and deploy the web apps.
Before a hub rollout, run `wardens-hub --check-upgrade --data-dir ...` (stopped) to see the
migration ahead. The step to 23 first hashes every ballot body in one transaction: it reads every
body once, shows no progress on `/v1/health` meanwhile, and a stop starts it over. It refuses,
leaving the file at 22, if two bodies of one election hold the same bytes or a package logged
inline has the bytes of a body row; `--check-upgrade` names either, and such a file stays with
the previous release. A starting hub listens at once: `/v1/health` answers 200 with
`"status":"starting"` or `"migrating"` and the current step (rows done and total where known)
while every other route answers 503 `Unavailable`, so a health check on any 200 survives a long
migration; `{"status":"ok"}` means ready. The hub logs the step every 10 s.
The hub's data directory holds the delivery ciphertexts of live elections and the keys they are
stored under, which are private: the
hub creates it with mode 0700, sets an existing one to 0700 and refuses to start if it cannot. Do
not share it with other local users ([Secrets and backups](SPEC.md#154-secrets-and-backups)).
Besides `hub.db` it holds `bodies/`, one write-once file per ballot body (envelope and proof):
`bodies/<election hex>/<aa>/<body_hash hex>`, `<body_hash hex>.env` once the purge dropped its
proof, and a `tmp/` per election that the start-up clears. Back up `hub.db` and `bodies/`
together, with the hub stopped. `wardens-hub --data-dir ... --check-bodies [election]` (stopped)
hashes every body file against its address, checks the length of every `.env` file, lists files
without a row and rows without a file, and exits non-zero if it finds any
([Ingest queue](SPEC.md#65-ingest-queue)). `--downgrade-schema 22` moves the bodies back into
`hub.db`.

Browsers read the hub only if its operator allows their origin, and write to it only if the
operator allows that too. The flags are repeatable and take `*` or a bare `http(s)://host[:port]`;
without them the hub sends no CORS header at all:

| Flag | Effect |
|---|---|
| `--cors-origin <origin\|*>` | Pages of that origin may read the `GET` routes, the [explorer API](#explorer) included |
| `--cors-write-origin <origin\|*>` | Pages of that origin may call the `POST` routes (create, close, submit); the warden WebSocket never carries CORS headers |
| `--member-answer-bytes BYTES` | Complaint and Ready answers written at once to one committee member's fetch token, per election, apart from the public 128 MiB budget (default 16 MiB; 0: none) |
| `--heavy-reads N` | Census, log and batch responses served at once (default 4, at least 1); `N / 2` of the seats are kept for requests without an `Origin` header, so browser pages cannot take them. Best effort, not a security boundary |

[Explorer API](SPEC.md#135-explorer-api) has the CORS rules.

Ballot bodies (a ballot's envelope and proof, by address), the batches formed from verified
rows, request bodies, the writer's cache and the per-voter-key rate have their own flags:

| Flag | Effect |
|---|---|
| `--ready-wait-ms N` | The oldest queued ballot is offered anyway this long after its announcement when fewer than q members reported it verified (default 2000) |
| `--body-reads N` | Body reads served at once to requests without a member's fetch token, and to a member's beyond its 16 seats per election (default 8) |
| `--body-read-rate BYTES` | Bytes per second of those reads, for the whole hub, while an election takes ballots or drains and custody needs the link: ballots queued or a member read in the last 5 s (default 16 MiB/s) |
| `--body-read-rate-idle BYTES` | The same rate at other times (default: unlimited) |
| `--body-budget-mib N` | MiB of request bodies read or admitted at once, hub-wide (default 256, at least 64); memory up to about twice this. The SDK's `Sequencer::enqueue_batches` sends requests of 16 MiB (`with_request_bytes`), so 16 slow uploads share the default |
| `--body-check-rate BYTES` | Bytes per second the background check of the body files reads, election by election (default 64 MiB/s, 0: unpaced) |
| `--body-check-period-secs N` | That check runs at start and then this often (default 86400, 0: at start only) |
| `--voter-burst N` | Packages one voter key may queue at once (default 10, 0: no limit); past it that key's envelope alone is refused `VoterRateLimited` with the wait until its next token. Keep it generous: revoting is the voter's answer to coercion |
| `--voter-refill-secs N` | One more package per voter key per this many seconds once its burst is spent (default 60) |

### Retention, disk space and metrics

Once an election ends the hub keeps only what an audit needs, and wardens and the gate keep
almost nothing of it ([Retention](SPEC.md#137-retention)): the hub purges refusals, the quarantine
and other operational rows right after the result, wardens delete their copies after destroying
the seed, and the gate drops bindings and mail counters. Nothing is kept for a grace period.
Databases created by this release give the freed space back on their own. Run the one-off
rewrite once on files created by an earlier release, each process stopped:

```sh
wardens-hub --data-dir $D/hub --vacuum      # every election finished or failed
warden vacuum --data-dir $D/w1              # no election may still hold a seed; one warden at a time
```

Each needs free space of twice the file. `GET /explorer/v1/metrics` reports per batch the phase
times and per warden the time each custody offer waited and took to write, and the hub logs a
summary every minute. Timers worth knowing at scale: `--nack-grace-secs` (10) bounds the
wait for slower wardens after a custody quorum, `--partial-grace-secs` (60) the wait after the
θ-th partial for the other connected wardens, whose partials cross-check the tally, and
`--close-guard-secs` (300) / `--close-guard-floor` (20 ballots/s)
start refusing ballots near the end that could not be logged before the close drain ends.

## Production binaries and the ballot policy

`wardens-hub` and `warden` (crate `wardens-daemons`) are the only hub and warden binaries. They
always inject the ballot STARK validator and the complaint proofs, and serve verified elections
only. Build them on their own, as under [Build](#build), so no test-only feature is unified in.
There are no policy files or directories: the organizer sends the ballot policy with the create
request, the hub stores and serves it, and each warden fetches it from the hub at the key ceremony
and checks it against the organizer-signed params. A warden keys every well-formed election its
hub forwards, so the hub's `--organizers` list is the only admission control.

```sh
D=/tmp/wardens-demo; mkdir -p $D
for i in 1 2 3; do target/release/warden keygen --data-dir $D/w$i; done \
  | awk '{print $1" warden-"NR}' > $D/trusted.txt     # `<slh_pk hex> <name>` per line
cp $D/trusted.txt $D/registry.txt                     # the hub registry, same format
echo "<organizer ML-DSA-65 public key hex>" > $D/organizers.txt  # who may create elections

target/release/wardens-hub --listen 127.0.0.1:8700 --data-dir $D/hub \
  --registry $D/registry.txt --organizers $D/organizers.txt \
  --ready-deadline-secs 1800 --tally-deadline-secs 3600 &
for i in 1 2 3; do
  target/release/warden run --data-dir $D/w$i --hub http://127.0.0.1:8700 \
    --trusted $D/trusted.txt --proving-slots 4 &
done
target/release/warden policy --data-dir $D/w1 --election <election id hex>  # what the stored policy commits to
```

`crates/wardens-daemons/tests/smoke.rs` runs one election on these entry points.
`warden run --body-mirror <url>` (repeatable) names caches of the hub's body route, tried in
order before the hub; each must be `https` unless its host is loopback, or the warden refuses to
start. A mirror that serves a wrong body or stalls is skipped for a while, and the hub is always
the last source ([Limits](SPEC.md#155-limits)).

Running a caching mirror. Any HTTP cache in front of the hub works if it:

- serves `GET /v1/elections/{id}/bodies/{body_hash}` under the URL given to `--body-mirror`, and
  forwards a miss to the hub with the request's `wardens-fetch` header, which carries the
  warden's seats on the body route;
- honours the hub's `Cache-Control` (a logged body is `immutable`, one not yet logged expires
  within the hour) and never caches an error;
- collapses concurrent misses of one address into one hub request, since every warden asks for
  every body;
- is reached over `https`, or on loopback on the warden's own host, so the token is not sent in
  the clear.

The warden checks every body against its address, so a mirror can delay a body but not change it.

[Binaries and the ballot policy](SPEC.md#133-binaries-and-the-ballot-policy) lists the extra flags
and the creation order; size `--proving-slots` and the deadlines from [The
residual](SPEC.md#105-the-residual). The tally deadline can be extended by the organizer up to 24 h
after the close or the end, a protocol constant (`MAX_TALLY_DEADLINE`) that the hub and the
wardens share, so neither has a flag for it.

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
`Organizer::create_csp_election(spec, csp_pk, max_voters, &trusted)`; the voter checks its credential
and builds the proven ballot with `wardens_circuit::voter::build_ballot` at its weight.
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
the hub returns against a locally loaded trusted list. A census election against the hub above: the organizer builds an `ElectionSpec` with a ballot mode
and the weight bound, creates the election (the SDK builds the policy and sends it with the create
request), waits for `Ready`, and closes it; each voter fetches the verified key set, builds a
proven ballot (`wardens_circuit::voter::build_ballot`) and casts it through a `Sequencer` or
`voter.cast`, and anyone audits the result with `verify_verified_election`.
`crates/wardens-e2e-verified/tests/verified.rs` shows the whole flow with real proofs.

A voter that submits its own ballot can call `voter.cast(&client, &keys, ..)`: the hub refuses a
ballot cast before the voter's latest logged, held or queued one (`CastAtBehind { min }`, a device
clock behind the earlier ballot), and `cast` signs it once more at `max(clock, min)` and submits it.
It returns once the hub stored the ballot (`Cast`); `wait_logged` follows it until it is logged and
certified. A sequencer cannot re-sign; it returns the refusal, and `SdkError::cast_at_behind` reads
the bound.

For a voter's receipt use `verify_ballot_counted_online` (or `verify_ballot_counted` on fetched
data). The online verifiers run their
CPU-heavy steps under `tokio::task::block_in_place`, so call them on a multi-thread Tokio runtime
(`#[tokio::main]` is one); on a current-thread runtime they block it while they verify.

## Published images

`.github/workflows/images.yml` publishes `ghcr.io/vocdoni/wardens` (hub, warden and CLI binaries),
`ghcr.io/vocdoni/wardens-explorer` and `ghcr.io/vocdoni/wardens-votingapp` on every push to
`main`, tagged `latest` and `sha-<commit>`. A deployment can track `latest` to follow `main`, or
pin a `sha-` tag. The explorer image also serves trusted-wardens lists given as
`EXPLORER_TRUSTED_LIST_<NAME>` variables at `/trusted/<name>.txt`, for hosts without a shared
volume; the voting app image does the same with `VOTINGAPP_TRUSTED_LIST_<NAME>`.

Against a running hub, `node scripts/testnet-smoke.mjs <hub url> <trusted list>` runs one
yes/no census election with proven ballots through the TypeScript SDK and checks the verified
result per statement, and
`node scripts/testnet-populate.mjs <hub url> <trusted list> <out dir> [<gate url> [<gate public url>
[<vote url>]]]` fills it with a demo set of verified elections, each ballot proven through the SDK:
one finished election per layout (single with blank, multiple, ranked, yesno) with a voter list
and one per layout with gate credentials, each closed, verified with every ballot proof checked
and read per layout against the ballots cast, and two elections left open for a week (a voter list
and the gate). It writes the verification codes, the links of the voters who have not voted yet
and `summary.json` to the out dir; without a gate the credential elections are skipped.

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
[organizing](packages/wardens-sdk-js/guides/organizer.md), [voting](packages/wardens-sdk-js/guides/voting.md),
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
  --election <election id hex> [--no-proofs]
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
receipts are unsigned. `verify` checks the ballot proof of every counted package by default, read
from the body route and bound by the freeze's `proofs_root`; `--no-proofs` skips that and the
report says so. A counted body the hub no longer serves gives `incomplete` with `errorCode`
`body_missing` (2), an excluded package whose signed complaint no listing serves `incomplete`
with `complaint_missing` (2), and a body other than the one the freeze bound `refuted` with
`substituted` (1). `bodiesBoundByFreeze` is `false` for an election frozen before protocol 14, whose bodies
the freeze does not bind. The CLI has no command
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
by the hub. The OpenAPI document is at `/explorer/v1/openapi.json` and committed as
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

`apps/votingapp` is a demo for a test network. An organizer writes a titled vote (a description and one ballot layout: single choice, multiple
choice, ranked or yes/no statements, [Election metadata](SPEC.md#45-election-metadata)) on `/new`, chooses who can vote and
shares it from `/manage/<id>`; each voter opens `/vote/<id>`, votes, receives a verification code
and can change the vote until it closes. There are three access modes: personal links, e-mail
invitations sent by the [gate](#running-the-gate), and an open link that asks for a robot check and
a CSP credential. The description (title, layout, options) is bound to the election id and
stored on the hub. The page checks a finished vote's results by itself and says so. Every ballot is proven in
the voter's browser. E-mail mode shows every voter's key to the organizer's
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
| `docker/compose.hub.yml` | One hub and the explorer. Needs `REGISTRY_FILE` and `ORGANIZERS_FILE` |
| `docker/compose.wardens.yml` | Three wardens against an existing hub (`HUB_URL`, `TRUSTED_FILE`); `docker compose -f docker/compose.wardens.yml --profile keygen run --rm keygen-1` (and `-2`, `-3`) prints a warden's public key and needs neither variable |
| `docker/compose.testnet.yml` | A whole network of throwaway keys: one hub (8700) with three wardens, the explorer (8080) and the voting app (8090), both with the hub preset, and the hub's gate (8095), which writes its mail to the `gate-outbox` volume |

```sh
docker compose -f docker/compose.testnet.yml up -d --wait
# hub        http://localhost:8700   explorer  http://localhost:8080
# voting app http://localhost:8090   gate      http://localhost:8095
# the trusted list: http://localhost:8080/trusted/hub.txt
docker compose -f docker/compose.testnet.yml down -v
```

The two apps' presets are URLs for the browser. From another machine set `PUBLIC_HOST` to the
address that machine reaches the server by, and `EXPLORER_PORT` or `VOTINGAPP_PORT` if 8080 or
8090 is taken:
`PUBLIC_HOST=192.0.2.10 EXPLORER_PORT=8081 docker compose -f docker/compose.testnet.yml up -d --wait`.

The test network starts its hub with `--allow-any-organizer`, `--cors-origin '*'` and
`--cors-write-origin '*'`, and has no TLS. Use it for development and tests only: a real
deployment lists its organizers, names its origins, terminates TLS and rate-limits in front of the
hub ([Limits](SPEC.md#155-limits)). The image runs as user 10001 and holds no test hooks
(`scripts/no-test-hooks.sh` checks the binaries during the build). The first build compiles the
whole workspace and the WebAssembly verifier, which takes a while.

`docker/e2e.sh` is the end-to-end test that CI runs (job `docker-e2e`). It builds the three images,
starts the network and runs the compose profile `e2e`:

- `e2e-check` runs the SDK's e2e suite (`packages/wardens-sdk-js/test/e2e`) from the built package:
  a census election with a revote and a voter in Chromium, a CSP election with a
  recast, each layout with browser-equivalent proving, verified results and receipts, the JSON API, a scan of every `/explorer/v1` route for
  the ballots' delivery ciphertexts, tampered hub answers that must be refuted, and the same checks
  through the native `wardens-cli`;
- `e2e-explorer` runs the explorer's Playwright suite against the explorer on that data, in strict
  mode (a skipped test fails the run). Its container uses host networking (`network_mode: host`),
  so the browser reaches the hub at the same `localhost` URL as the explorer's preset. On Docker
  Desktop (macOS, Windows) host networking must be enabled in its settings, or this step cannot
  reach the hub;
- `e2e-gate` then runs an election in each access mode (links, e-mail through
  the gate's outbox, open with gate credentials) with a revote, its results read per layout and
  its receipts checked by verification code (`packages/wardens-sdk-js/test/e2e/gate.test.ts`);
- `e2e-votingapp` runs the voting app's Playwright suite (`apps/votingapp/e2e`), strict too: each
  access mode from the editor to the result, with a revote and an accessibility check (axe-core)
  of each page, and
- `e2e-explorer-described` runs the explorer's `described` project on the three elections the
  voting app's suite made, one per access mode: their titles, verification codes, the result
  block, participation, the committee and the glossary, with the same axe check.

```sh
EXPLORER_PORT=8080 docker/e2e.sh   # ports 8700 and EXPLORER_PORT must be free
```

It removes the network and its volumes when it ends, exits with the first failing step's status
and copies the results (`demo.json`, receipts, the Playwright report; the logs on failure) to
`E2E_OUT_DIR` (default `./e2e-out`).

## Tests and benchmarks

```sh
cargo test --release --all-features                         # fast crates, wardens end to end included
cargo test --release --workspace                            # every test; proving tests need release
cargo test --release -p wardens-e2e-verified -- --nocapture # end to end with real proofs, with its timings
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
end-to-end tests, the STARK tests, a release build with a simulator smoke run (real proofs),
the wasm32 build with its known answers, and `scripts/wasm-bench.sh` at ν = 16 and at the widest
policy the hub admits.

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
| `wardens-hub` | The hub library: HTTP API, warden sessions, sqlite batch log, election state machine |
| `wardens-node` | The warden daemon library: custody, catch-up, tally, secret destruction |
| `wardens-sdk` | Organizer, voter, sequencer and verifier clients |
| `csp` | Credential service provider library |
| `wardens-gate` | The voting app's invitation mailer and challenge-gated CSP (binary `wardens-gate`) |
| `wardens-sim` | Election simulator and load tester (binary `wardens-sim`) |
| `wardens-e2e` | End-to-end tests over real sockets |
| `wardens-ballot` | Ballot modes, policy, packing and witness encoding, without Plonky3 |
| `wardens-circuit` | The ballot STARK, its validator and the voter's prover ([STATEMENT.md](crates/wardens-circuit/STATEMENT.md)) |
| `wardens-complaint` | The complaint proof ([README](crates/wardens-complaint/README.md), binary `complaint-bench`) |
| `wardens-wasm` | The WASM ballot prover and its Node harnesses |
| `wardens-daemons` | The production binaries `wardens-hub` and `warden`, with the proof systems injected |
| `wardens-sdk-wasm` | The SDK's WebAssembly and native exports: keys, organizer and voter operations, the whole-election and receipt verifier |
| `wardens-cli` | `wardens-cli verify election`, `verify receipt`, `verify group` and `watch group` |
| `wardens-e2e-verified` | End-to-end tests with real proofs |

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
