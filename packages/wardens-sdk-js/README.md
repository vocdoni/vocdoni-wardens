# Wardens SDK

TypeScript SDK for [vocdoni-wardens](../../README.md), the post-quantum voting protocol where a committee of wardens holds the ballots' secrets. It reads a hub's public explorer API and verifies elections and ballot receipts with the protocol's Rust verifier compiled to WebAssembly.

It also organizes and votes: `sdk.organizer` creates, closes and follows elections, `sdk.voter` builds, casts and follows ballots, `sdk.csp` issues CSP credentials and `sdk.verifier` runs the checks. The facade has shortcuts for the common calls: `createElection`, `waitForReady`, `closeElection`, `waitForResult`, `castBallot`, `waitForBallotStatus`, `verifyElection` and `checkReceipt`. Names may still change.

Two status types exist: `BallotStatus` is a ballot's fate as the voter service follows it (`unknown`, `quarantined`, `rejected`, `logged`, `superseded`, `excluded`, `counted`); `BallotLookupStatus` is the explorer API's own word on a package (`unknown`, `logged`, `quarantined`, `rejected`), reported by the hub.

## Overview

A hub collects ballot packages, has the wardens acknowledge them in batches, and publishes a log, the wardens' partial sums and the tally. Anyone can re-check all of it: the log chain, every custody certificate, every ballot's eligibility, the exclusions and the tally.

The SDK has two halves, and it matters which one an answer comes from:

- `sdk.api` is a typed client of the hub's JSON API (`/explorer/v1`). What it returns is **reported by the hub**. It is what an explorer shows; it is not evidence.
- `sdk.verifyElection()` and `sdk.checkReceipt()` run the verifier against a **trusted-wardens list** that you supply. Their report does not rest on the hub's word. No verification logic is written in TypeScript: the SDK loads the `wardens-sdk-wasm` package and passes its report on.

A check is as independent as its trusted list. Take the list from the election's organizer or from the wardens, not from the hub you are checking.

## Quick start

Requires Node.js 18 or newer, or a current browser through a bundler. The package ships ESM and CommonJS builds with their types.

```bash
pnpm add @vocdoni/wardens-sdk
```

Read a hub:

```typescript
import { WardensSDK, formatDecimal } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl: 'http://localhost:8700' });

const info = await sdk.api.info();
console.log(`${info.wardensConnected}/${info.wardens} wardens connected`);

const { elections, pagination } = await sdk.api.elections.list({ state: 'finished', limit: 10 });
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
  hubUrl: 'http://localhost:8700',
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

### The WASM runtime

The SDK ships one `.wasm` and loads it on the first call that needs it, never for `sdk.api`. Its sha256 is compiled into the SDK and checked before every compile: other bytes give `WasmError` `integrity`. Seeds live in a `keys` worker, ballots are built in a `work` worker per SDK, and each verification runs in a `verify` worker of its own. Node workers keep the process alive only while a call is pending.

Every SDK given no `runtime` shares a default one. `createRuntime()` makes another, which its creator ends with `runtime.destroy()`; an SDK given options instead creates and destroys its own:

```typescript
import { WardensSDK, createRuntime } from '@vocdoni/wardens-sdk';

const runtime = createRuntime();
const a = new WardensSDK({ hubUrl, trustedWardens: listText, runtime });
const b = new WardensSDK({ hubUrl: otherHub, trustedWardens: listText, runtime });
// ...
await a.destroy(); // ends a's work worker, not the runtime
await runtime.destroy(); // zeroizes the runtime's keys, then ends its workers
```

`RuntimeOptions`: `inline` (one in-process instance, no workers), `wasm` (another location of the same file) and `workerFactory` (workers that run `@vocdoni/wardens-sdk/worker`). Pages need a CSP with `script-src 'wasm-unsafe-eval'` and `worker-src 'self'`; Vite needs `optimizeDeps: { exclude: ['@vocdoni/wardens-sdk'] }`.

`createVerifierWorker`, `createWasmVerifier`, `serveVerifier` (now `@vocdoni/wardens-sdk/verifier-worker`) and the `verifier` option are deprecated: they run a wasm-bindgen package the application builds itself.

## Usage

### Configuration

| Option | Meaning |
|---|---|
| `hubUrl` | Base URL of the hub. Required. |
| `trustedWardens` | The trusted-wardens list as text: one `<slh_pk hex> <display name>` per line; blank lines and `#` lines are ignored. |
| `trustSource` | `user` (default with a list) or `config` (a list the application's operator supplied). |
| `runtime` | A shared `createRuntime()` runtime, which the SDK never destroys, or `RuntimeOptions` for one it owns. Default: the shared default runtime. |
| `verifier` | Deprecated: `createVerifierWorker(...)` or `createWasmVerifier(...)` instead of the runtime. |
| `fetch` | Replaces the global `fetch`. |
| `clock` | Unix seconds; every protocol time comes from it. Default: the system clock. |
| `timeouts` | `requestMs` (60 s, each GET and the create, close and extend POSTs) and `submitMs` (120 s, ballot batches). |
| `retry` | `attempts` (16) and `backoffMs` (250) of the retry schedule, which also stops after 60 s of waits. |
| `verifyHub` | Refuse at `init()` a hub on other protocol versions (default true). |
| `logger` | `debug`, `info`, `warn`, `error`; silent by default. It never receives hub text, keys or votes. |

`sdk.api` works at once; every other method needs `await sdk.init()` first.

### Reading the hub

| Call | Returns |
|---|---|
| `sdk.api.info()` | Versions, whether the hub runs verified elections, warden and election counts |
| `sdk.api.elections.list({ page, limit, state, organizer })` | Election summaries, newest first |
| `sdk.api.elections.get(id)` | Summary, signed params, committee, log heads, counts |
| `sdk.api.elections.batches(id, { page, limit })` | Log entries |
| `sdk.api.elections.batch(id, batchNo)` | One entry with its signer indices |
| `sdk.api.elections.batchBallots(id, batchNo, { page, limit })` | The packages of a batch |
| `sdk.api.elections.ballot(id, pkgDigest)` | Status of one package, a union on `status`: `logged` (with its header), `quarantined`, `rejected` or `unknown` |
| `sdk.api.elections.result(id)` | Tally, partial sums, freeze data |
| `sdk.api.elections.exclusions(id, { page, limit })` | Excluded packages, `{ pkgDigest }` each |
| `sdk.api.elections.complaints(id, { page, limit })` | Complaints about logged packages |
| `sdk.api.wardens.list({ page, limit })` | The hub's registry (informational) |
| `sdk.api.search(q)` | The hits for an election id, or `<electionId>/<pkgDigest>` |

Pages are 0-based; `limit` is 1 to 100. Ids are lowercase hex; an optional `0x` and either case are accepted on input. Committee indices are 1-based. `stateCount(info, state)` reads the election count of a state from `info.elections`. An answer over 1 MiB is refused, and a busy hub (503, code 5030) is retried after its `Retry-After`, at most 8 tries and 60 s of waits.

Tallies, sums, weights and `maxValue` are u64 values served as **decimal strings**, because a JSON number loses precision above 2^53. They stay strings in the SDK; `parseDecimal` gives the exact `bigint`, `formatDecimal` groups digits for display, and a hub that sends such a value as a number gets a `HubDecodeError` instead of a silently wrong figure.

### Verifying an election

`sdk.verifyElection(id, { checkBallotProofs, receipt, onProgress, signal, selfConsistency })` (also `sdk.verifier.verifyElection`) resolves with a `Report` whatever the outcome:

| `verdict` | Meaning |
|---|---|
| `verified` | Every check passed on the data the hub served. Read `state`: a proven `failed_inconsistent` is a verified failure, and has no tally. |
| `refuted` | The data is wrong. |
| `incomplete` | The check could not finish (network, limit, trap, missing policy). It says nothing about the election. |
| `notClosed` | The election has no manifest yet. |
| `cancelled` | The `signal` was aborted. |

`Report`, `ReceiptReport` and `Progress` are the wasm crate's types. The report also carries `verifiedElection` (from the authenticated params), `tally` (per field for a stock election, per packed lane for a verified one, as the hub publishes it), `consistency`, `partials` (a count), `checkKind`, `ballotProofsChecked`, `receipt` (the fate of the package you named; read it only when the verdict is `verified`), `trustSource`, `trustListSha256` and `bytesReceived`. A report belongs to the run that produced it: do not show it next to another hub, election, trusted list or proof option. `onProgress` gets `{ phase, batchesDone, batchesTotal, proofsChecked }`; `batchesDone` starts again at 0 in the `revisit` phase.

Before a run the SDK reads the election's size (`sdk.planVerification`) and refuses above 100,000 ballots, or 2,000 with every ballot proof checked, with a `VerificationLimitError` whose `plan.cliCommand` is the native equivalent.

### Checking a receipt

A receipt file is `{ "electionId", "pkgDigest", "paramsHex" }`, as the voting application saved it (`castBallot` returns one).

```typescript
const receipt = parseReceipt(await readFile('receipt.json', 'utf8'));
const light = await sdk.checkReceipt(receipt);                       // verified elections
const full = await sdk.verifyElection(receipt.electionId, { receipt }); // any election
console.log(light.receipt?.counted, full.receipt);
```

The light check pins the election to the params in the receipt, relies on fewer than r dishonest wardens, and cannot tell why a receipt is not counted. The full check can; given a whole receipt it pins its params too (`receipt.pinned`), and params the hub does not serve give `refuted`. A bare digest is an unpinned lookup. Either way the hub sees which receipt is asked about, and from which address.

### Trust

The list goes in the configuration; `init()` checks its syntax and throws `TrustAnchorError` (`malformed` or `empty`), and `sdk.trust` then gives its source and size. The SDK never falls back to another list: without one, `verifyElection` and `checkReceipt` throw `TrustAnchorError` `missing`.

`verifyElection(id, { selfConsistency: true })` checks against the hub's own warden list instead, and only when no list is configured: the report then has `trustSource: 'hub'` and shows only that the hub is consistent with itself. Never present it as a verification.

### Errors

| Error | When |
|---|---|
Every error is a `WardensError` with a string `code` and a `retryable` flag.

| Error | When |
|---|---|
| `ExplorerApiError` | The explorer API answered `{error, code}`: `apiCode`, `status`, `retryAfter`, `detail` (the hub's text), `notFound`, `busy` |
| `HubNetworkError` | No answer: down, refused by CORS (a browser cannot tell them apart) or `timedOut` |
| `HubHttpError`, `HubDecodeError`, `HubResponseTooLargeError` | An answer that is not the API's, or over its size cap |
| `HubApiError` | A protocol route (`/v1`) refused: `hubCode`, `detail`, `batchErrors` |
| `ConfigError`, `NotInitializedError`, `HubVersionError` | A bad configuration, a call before `init()`, a hub on other protocol versions |
| `InvalidInputError`, `ReceiptError` | An argument the hub would refuse (`reason` `integer`, `hex`, ...), a malformed receipt |
| `TrustAnchorError` | A missing, malformed or empty list, or `selfConsistency` beside a list |
| `WasmError` | The `.wasm` failed to load (`load`), its sha256 pin (`integrity`), trapped (`trap`) or lost its worker (`worker`) |
| `VerificationLimitError` | An election too large for the in-browser check |

Hub text (`detail`, `body`) stays on the error object, cut at 512 characters; it is never logged or copied into a message. An aborted `signal` rejects with its reason.

## Development

```bash
pnpm install          # at the repository root
pnpm --filter @vocdoni/wardens-sdk wasm:dev   # wasm/: the .wasm, its glue and manifest.json
pnpm --filter @vocdoni/wardens-sdk lint
pnpm --filter @vocdoni/wardens-sdk test
pnpm --filter @vocdoni/wardens-sdk build
```

`pnpm build` needs `wasm/`; the unit tests skip their real-WASM cases without it.

`pnpm test:e2e` runs against live hubs and is skipped without `HUB_URL`. It also takes `ELECTION_ID`, `TRUSTED_LIST`, `VERIFIER_PKG` (the wasm package's JS entry, built `--target nodejs`), `EXPECTED_TALLY` and `RECEIPT_FILE`; see `test/e2e/hub.test.ts`.

The API types are generated from the hub's `apps/explorer/openapi.json` into `src/api/openapi.ts` by `pnpm gen:api`; `pnpm gen:api:check` fails when the committed file is stale. `src/api/types.ts` only names them. `createMockVerifierModule` stands in for the wasm package in tests and development.

## License

[Business Source License 1.1](../../LICENSE), as the rest of this repository.
