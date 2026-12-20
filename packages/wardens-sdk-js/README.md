# Wardens SDK

TypeScript SDK for [vocdoni-wardens](../../README.md), the post-quantum voting protocol where a committee of wardens holds the ballots' secrets. It organizes elections, casts ballots, issues CSP credentials, reads a hub's public explorer API and verifies elections and ballot receipts. The protocol's Rust code runs inside the SDK as WebAssembly; no protocol or verification logic is written in TypeScript.

The package is not published yet. Build it from this repository (see [Development](#development)).

## Reported or verified

A hub can say anything. The SDK keeps two kinds of answer apart:

- `sdk.api` is a typed client of the hub's JSON API (`/explorer/v1`). What it returns is reported by the hub. It is what an explorer shows; it is not evidence.
- `sdk.verifyElection()` and `sdk.checkReceipt()` run the verifier against a trusted-wardens list that you supply. Their report does not rest on the hub's word. Every call that trusts hub data (preparing and creating elections, building ballots, following a ballot) needs the same list and checks the data against it first.

A check is as independent as its list: take it from the election's organizer or from the wardens, not from the hub you are checking. The SDK embeds no hub and no list. [Trust](guides/trust.md) has the rules.

## Quick start

Requires Node.js 22 or newer, or a current browser through a bundler. The package ships ESM and CommonJS builds with their types.

The package is not on npm: use it from this pnpm workspace (`"@vocdoni/wardens-sdk": "workspace:*"`, as the [explorer](../../apps/explorer/package.json) does) after the build in [Development](#development).

Read a hub:

```typescript
import { WardensSDK, formatDecimal } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl: 'https://hub.example.org' });

const info = await sdk.api.info();
console.log(`${info.wardensConnected}/${info.wardens} wardens connected`);

const { elections } = await sdk.api.elections.list({ state: 'finished', limit: 10 });
for (const e of elections) {
  const result = await sdk.api.elections.result(e.electionId);
  console.log(e.electionId, result.tally?.map(v => formatDecimal(v)));
}
```

Verify an election. The check runs in a worker of the SDK's WASM runtime, in Node as in a browser:

```typescript
import { readFile } from 'node:fs/promises';
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({
  hubUrl: 'https://hub.example.org',
  trustedWardens: await readFile('trusted.txt', 'utf8'),
});
await sdk.init(); // checks the list's syntax and the hub's protocol versions; loads no WASM

const report = await sdk.verifyElection(electionId, {
  onProgress: p => console.log(`${p.phase}: batch ${p.batchesDone}/${p.batchesTotal}`),
});
if (report.verdict === 'verified' && report.state === 'finished') {
  console.log('tally', report.tally); // computed by the check, not read from the hub's JSON
}
```

Run an election from creation to a verified result. The organizer and the voter have a key each; `LocalSigner` keeps its seed inside the WASM runtime:

```typescript
import { LocalSigner, WardensSDK, modeOfLayout, serializeReceipt } from '@vocdoni/wardens-sdk';

const organizerKey = await LocalSigner.generate();
const voterKey = await LocalSigner.generate();
const yes = { title: 'Yes', description: '' };
const no = { title: 'No', description: '' };
const organizer = new WardensSDK({ hubUrl, trustedWardens, signer: organizerKey });
const voter = new WardensSDK({ hubUrl, trustedWardens, signer: voterKey });
await Promise.all([organizer.init(), voter.init()]);

const { electionId } = await organizer.createElection({
  nu: 3,
  theta: 2,
  quorumQ: 2,
  end: new Date(Date.now() + 3600_000),
  eligibility: { type: 'census', voters: [{ publicKey: await voterKey.getPublicKey() }] },
  // One of two options; every ballot proves it follows this mode.
  ballot: { mode: modeOfLayout({ type: 'single', options: [yes, no] }) },
});
await organizer.waitForReady(electionId);

let saved = ''; // keep the receipt somewhere durable
const cast = await voter.castBallot(
  { electionId, votes: [1, 0] },
  {
    onBuilt: ballot => {
      saved = serializeReceipt(ballot.receipt);
    },
  }
);
await voter.waitForBallotStatus(electionId, cast.pkgDigest); // queued -> logged, certified

await organizer.closeElection(electionId);
const result = await organizer.waitForResult(electionId, { verify: true });
console.log(result.trust, result.fieldTally); // 'verified' [1n, 0n]

await Promise.all([organizer.destroy(), voter.destroy()]);
await Promise.all([organizerKey.destroy(), voterKey.destroy()]); // the SDKs do not own the keys
```

Every election is verified: the SDK sends the ballot policy with the create request and proves each ballot in WASM before it is signed ([the organizer guide](guides/organizer.md)).

## Guides

| Guide | Covers |
|---|---|
| [Trust](guides/trust.md) | The trusted-wardens list, which calls need it, self-consistency checks |
| [Organizer](guides/organizer.md) | Creating, following, closing and reading an election; ballot modes and layouts; recovery after a lost answer |
| [Voting](guides/voting.md) | Casting, `onBuilt` recovery, revotes, signers, CSP credentials, the private envelope, ballot statuses |
| [Groups](guides/groups.md) | National votes as groups of shard elections: routing a voter, reruns, verifying a group |
| [Descriptions](guides/descriptions.md) | Election descriptions and their four layouts, results per layout, verification codes, the gate client |
| [Verify](guides/verify.md) | Verifying an election, checking a receipt, reading a report, size limits |
| [Errors](guides/errors.md) | Every error class and what to do about it |

[llms.txt](llms.txt) indexes these files for language models.

## Configuration

| Option | Meaning |
|---|---|
| `hubUrl` | Base URL of the hub. Required. |
| `trustedWardens` | The trusted-wardens list as text: one `<slh_pk hex> <display name>` per line; blank lines and `#` lines are ignored. |
| `trustSource` | `user` (default with a list) or `config` (a list the application's operator supplied). |
| `signer` | A `WardensSigner` for the calls that sign: `LocalSigner`, or your own device or service. The SDK never destroys it. |
| `runtime` | A shared `createRuntime()` runtime, which the SDK never destroys, or `RuntimeOptions` for one it owns. Default: the shared default runtime. |
| `fetch` | Replaces the global `fetch`. |
| `clock` | Unix seconds; every protocol time comes from it. Default: the system clock. |
| `timeouts` | `requestMs` (60 s, each GET and the create, close and extend POSTs) and `submitMs` (120 s, ballot batches). |
| `retry` | `attempts` (16) and `backoffMs` (250) of the retry schedule, which also stops after 60 s of waits. |
| `verifyHub` | Refuse at `init()` a hub on other protocol versions (default true). |
| `logger` | `debug`, `info`, `warn`, `error`; silent by default. It never receives hub text, keys, votes or credentials. |

`sdk.api` works at once; every other method needs `await sdk.init()` first. The facade has shortcuts for the common calls (`createElection`, `waitForReady`, `closeElection`, `waitForResult`, `castBallot`, `waitForBallotStatus`, `verifyElection`, `checkReceipt`); the same calls and more are on `sdk.organizer`, `sdk.voter`, `sdk.csp` and `sdk.verifier`.

## Reading the hub

| Call | Returns |
|---|---|
| `sdk.api.info()` | Versions, warden and election counts |
| `sdk.api.elections.list({ page, limit, state, organizer })` | Election summaries, newest first |
| `sdk.api.elections.get(id)` | Summary, signed params, committee, log heads, counts |
| `sdk.api.elections.batches(id, { page, limit })` | Log entries |
| `sdk.api.elections.batch(id, batchNo)` | One entry with its signer indices |
| `sdk.api.elections.batchBallots(id, batchNo, { page, limit })` | The packages of a batch |
| `sdk.api.elections.ballot(id, pkgDigest)` | Status of one package, a union on `status`: `logged` (with its header), `queued`, `refused`, `quarantined`, `rejected` or `unknown` |
| `sdk.api.elections.result(id)` | Tally, partial sums, freeze data |
| `sdk.api.elections.exclusions(id, { page, limit })` | Excluded packages, `{ pkgDigest }` each |
| `sdk.api.elections.complaints(id, { page, limit })` | Complaints about logged packages |
| `sdk.api.wardens.list({ page, limit })` | The hub's registry (informational) |
| `sdk.api.search(q)` | The hits for an election id, or `<electionId>/<pkgDigest>` |

Pages are 0-based; `limit` is 1 to 100. Ids are lowercase hex; an optional `0x` and either case are accepted on input. Committee indices are 1-based. `stateCount(info, state)` reads the election count of a state from `info.elections`. An answer over 1 MiB is refused, and a busy hub (503, code 5030) is retried after its `Retry-After`, at most 8 tries and 60 s of waits.

Tallies, sums, weights and `maxValue` are u64 values served as decimal strings, because a JSON number loses precision above 2^53. They stay strings in `sdk.api`; `parseDecimal` gives the exact `bigint`, `formatDecimal` groups digits for display, and a hub that sends such a value as a number gets a `HubDecodeError` instead of a silently wrong figure. The organizer and voter services return `bigint`.

Two status types exist. `BallotStatus` is a ballot's fate as the voter service follows it (`unknown`, `queued`, `refused`, `quarantined`, `rejected`, `logged`, `superseded`, `excluded`, `counted`). `BallotLookupStatus` is the explorer API's own word on a package (`unknown`, `queued`, `refused`, `logged`, `quarantined`, `rejected`), reported by the hub.

## The WASM runtime

The SDK ships one `.wasm` and loads it on the first call that needs it, never for `sdk.api` except `api.elections.metadata`, which checks a description in it. A page that imports only `ExplorerApi` bundles no WASM. Its sha256 is compiled into the SDK and checked before every compile: other bytes give `WasmError` `integrity`. Seeds live in a `keys` worker, ballots are built in a `work` worker per SDK, and each verification runs in a `verify` worker of its own. Node workers keep the process alive only while a call is pending.

Every SDK given no `runtime` shares a default one. `createRuntime()` makes another, which its creator ends with `runtime.destroy()`; an SDK given options instead creates and destroys its own:

```typescript
import { WardensSDK, createRuntime } from '@vocdoni/wardens-sdk';

const shared = createRuntime();
const a = new WardensSDK({ hubUrl, trustedWardens, runtime: shared });
const b = new WardensSDK({ hubUrl: 'https://other.example.org', trustedWardens, runtime: shared });
// ...
await a.destroy(); // ends a's work worker, not the runtime
await b.destroy();
await shared.destroy(); // zeroizes the runtime's keys, then ends its workers
```

`RuntimeOptions`: `inline` (one in-process instance, no workers, no isolation), `wasm` (another location of the same file) and `workerFactory` (workers that run `@vocdoni/wardens-sdk/worker`).

## In a browser

- The page needs a content security policy that allows `script-src 'wasm-unsafe-eval'` and `worker-src 'self'`. Without `crypto.subtle` (plain http) the SDK falls back to its own SHA-256.
- Vite needs `optimizeDeps: { exclude: ['@vocdoni/wardens-sdk'] }`, so the worker and `.wasm` URLs stay resolvable.
- Reading needs the hub to run with `--cors-origin <your origin>`; casting, creating and closing from a page need `--cors-write-origin <your origin>` as well. A hub with neither sends no CORS headers, and a browser then reports a network error that looks like an outage (`HubNetworkError`).
- A browser verifies at most 100,000 ballots, or 2,000 when it checks every ballot proof, a bound on a tab's memory. Above that `verifyElection` throws `VerificationLimitError`, whose `plan.cliCommand` is the native check. Node runs any size.
- A page that holds seeds should destroy its keys (`signer.destroy()`) when it is done; closing the tab ends the workers but gives no zeroization guarantee.

The [explorer](../../apps/explorer/README.md) is an application built on this package.

## Development

```bash
pnpm install                                  # at the repository root
scripts/sdk-wasm-build.sh production          # at the repository root: wasm/ with the .wasm, its glue and manifest.json
pnpm --filter @vocdoni/wardens-sdk build      # dist/, which the explorer and docs:check use
pnpm --filter @vocdoni/wardens-sdk lint
pnpm --filter @vocdoni/wardens-sdk test
pnpm --filter @vocdoni/wardens-sdk docs:check # type-checks every code block of the README and the guides, checks links
```

`pnpm build` needs `wasm/`; the unit tests skip their real-WASM cases without it. `docs:check` needs a build, since it compiles the documentation's code against `dist/`. After editing a guide, `pnpm docs:build` rewrites `llms.txt`.

`pnpm test:e2e` runs against live hubs: `test/e2e/hub.test.ts` reads one hub and is skipped without `HUB_URL`; `test/e2e/network.test.ts` runs whole elections on the Docker test network and is skipped unless `WARDENS_E2E=1`. Both list their variables at the top; `docker/e2e.sh` at the repository root runs them.

The API types are generated from the hub's `apps/explorer/openapi.json` into `src/api/openapi.ts` by `pnpm gen:api`; `pnpm gen:api:check` fails when the committed file is stale. `src/api/types.ts` only names them.

The Docker test network in `docker/` runs one hub with its three wardens, the explorer, the voting app and a gate for development and end-to-end tests ([README](../../README.md#docker-test-network)).

## License

[Business Source License 1.1](../../LICENSE), as the rest of this repository.
