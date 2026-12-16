# Wardens SDK

TypeScript SDK for [vocdoni-wardens](../../README.md), the post-quantum voting protocol where a committee of wardens holds the ballots' secrets. It reads a hub's public explorer API and verifies elections and ballot receipts with the protocol's Rust verifier compiled to WebAssembly.

This first version is read and verify only. Creating elections and voting are not part of it yet; the layout (`src/core`, `src/api`, `src/verifier`, the `WardensSDK` facade) leaves room for them, and names may still change.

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

Verify an election in Node, with the wasm package built `--target nodejs`:

```typescript
import { readFile } from 'node:fs/promises';
import { WardensSDK, createWasmVerifier } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({
  hubUrl: 'http://localhost:8700',
  trustedWardens: await readFile('trusted.txt', 'utf8'),
  verifier: createWasmVerifier(() => import('./pkg/wardens_sdk_wasm.js')),
});

const report = await sdk.verifyElection(electionId, {
  onProgress: p => console.log(`batch ${p.batchesDone}/${p.batchesTotal ?? '?'}`),
});
if (report.verdict === 'verified' && report.state === 'finished') {
  console.log('tally', report.tally); // computed by the check, not read from the hub's JSON
}
```

In a browser the verifier runs in a Web Worker. The worker script is yours, so that your bundler resolves the wasm package:

```typescript
// verifier.worker.ts
import { serveVerifier } from '@vocdoni/wardens-sdk/worker';
serveVerifier(() => import('./pkg/wardens_sdk_wasm.js'));
```

```typescript
import { WardensSDK, createVerifierWorker } from '@vocdoni/wardens-sdk';

const verifier = createVerifierWorker(
  () => new Worker(new URL('./verifier.worker.ts', import.meta.url), { type: 'module' })
);
const sdk = new WardensSDK({ hubUrl, trustedWardens: listText, verifier });
```

## Usage

### Configuration

| Option | Meaning |
|---|---|
| `hubUrl` | Base URL of the hub. Required. |
| `trustedWardens` | The trusted-wardens list as text: one `<slh_pk hex> <display name>` per line; blank lines and `#` lines are ignored. |
| `trustSource` | `user` (default with a list), `config` (a list the application's operator supplied) or `hub` (no list; see [Trust](#trust)). |
| `verifier` | `createVerifierWorker(...)` or `createWasmVerifier(...)`. Not needed to read the API. |
| `fetch`, `timeoutMs`, `busyRetries` | HTTP details of the JSON client. |

### Reading the hub

| Call | Returns |
|---|---|
| `sdk.api.info()` | Versions, whether the hub runs verified elections, warden and election counts |
| `sdk.api.elections.list({ page, limit, state, organizer })` | Election summaries, newest first |
| `sdk.api.elections.get(id)` | Summary, signed params, committee, log heads, counts |
| `sdk.api.elections.batches(id, { page, limit })` | Log entries |
| `sdk.api.elections.batch(id, batchNo)` | One entry with its signer indices |
| `sdk.api.elections.batchBallots(id, batchNo, { page, limit })` | The packages of a batch |
| `sdk.api.elections.ballot(id, pkgDigest)` | Status of one package: `logged`, `quarantined`, `rejected` or `unknown` |
| `sdk.api.elections.result(id)` | Tally, partial sums, freeze data |
| `sdk.api.elections.exclusions(id, { page, limit })` | Excluded package digests |
| `sdk.api.elections.complaints(id, { page, limit })` | Complaints about logged packages |
| `sdk.api.wardens.list({ page, limit })` | The hub's registry (informational) |
| `sdk.api.search(q)` | Resolves an election id, or `<electionId>/<pkgDigest>` |

Pages are 0-based; `limit` is 1 to 100. Ids are lowercase hex; an optional `0x` and either case are accepted on input.

Tallies, sums, weights and `maxValue` are u64 values served as **decimal strings**, because a JSON number loses precision above 2^53. They stay strings in the SDK; `parseDecimal` gives the exact `bigint`, `formatDecimal` groups digits for display, and a hub that sends such a value as a number gets a `WardensResponseError` instead of a silently wrong figure.

### Verifying an election

`sdk.verifyElection(id, { checkBallotProofs, receipt, onProgress, signal })` resolves with a `VerificationReport` whatever the outcome:

| `verdict` | Meaning |
|---|---|
| `verified` | Every check passed on the data the hub served. Read `state`: a proven `failed_inconsistent` is a verified failure, and has no tally. |
| `refuted` | The data is wrong. |
| `incomplete` | The check could not finish (network, limit, trap, missing policy). It says nothing about the election. |
| `notClosed` | The election has no manifest yet. |
| `cancelled` | The `signal` was aborted. |

The report also carries `tally`, `consistency`, `partials`, `checkKind`, `ballotProofsChecked`, `receipt` (the fate of the package you named), `trustSource`, `trustListSha256` and `bytesReceived`. A report belongs to the run that produced it: do not show it next to another hub, election, trusted list or proof option.

Before a run the SDK reads the election's size (`sdk.planVerification`) and refuses above 100,000 ballots, or 2,000 with every ballot proof checked, with a `VerificationLimitError` whose `plan.cliCommand` is the native equivalent.

### Checking a receipt

A receipt file is `{ "electionId", "pkgDigest", "paramsHex" }`, as `wardens-cli vote --receipt-out` writes it.

```typescript
const receipt = sdk.parseReceipt(await readFile('receipt.json', 'utf8'));
const light = await sdk.checkReceipt(receipt);                       // verified elections
const full = await sdk.verifyElection(receipt.electionId, { receipt }); // any election
console.log(light.receipt?.counted, full.receipt);
```

The light check pins the election to the params in the receipt, relies on fewer than r dishonest wardens, and cannot tell why a receipt is not counted. The full check can. Either way the hub sees which receipt is asked about, and from which address.

### Trust

```typescript
const anchor = sdk.setTrustedWardens(listText);       // throws TrustListError when malformed
console.log(anchor.sha256, anchor.wardens.length);    // show these before a run
```

A malformed list leaves no anchor set; the SDK never falls back to another list. `sdk.useHubWardens()` selects the hub's own warden list instead: the report then has `trustSource: 'hub'` and shows only that the hub is consistent with itself. Never present it as a verification.

### Errors

| Error | When |
|---|---|
| `WardensApiError` | The hub answered `{error, code}`: `code`, `status`, `retryAfter`, `notFound`, `busy` |
| `WardensNetworkError` | No usable answer: `kind` is `unreachable` (down, or no CORS headers), `notAHub`, `timeout` or `aborted` |
| `WardensInputError` | An argument the hub would refuse: not hex, a bad page or limit |
| `WardensResponseError` | A 200 answer that breaks the API's conventions |
| `TrustListError`, `ReceiptError` | A malformed trusted list or receipt |
| `VerifierUnavailableError`, `VerificationLimitError` | A check that cannot start |

Busy answers (503, code 5030) are retried after their `Retry-After`, twice by default.

## Development

```bash
pnpm install          # at the repository root
pnpm --filter @vocdoni/wardens-sdk lint
pnpm --filter @vocdoni/wardens-sdk test
pnpm --filter @vocdoni/wardens-sdk build
```

`pnpm test:e2e` runs against live hubs and is skipped without `HUB_URL`. It also takes `ELECTION_ID`, `TRUSTED_LIST`, `VERIFIER_PKG` (the wasm package's JS entry, built `--target nodejs`), `EXPECTED_TALLY` and `RECEIPT_FILE`; see `test/e2e/hub.test.ts`.

The API types in `src/api/types.ts` are written by hand from the hub's route table and will be replaced by types generated from its `openapi.json`. `createMockVerifierModule` stands in for the wasm package in tests and development.

## License

[Business Source License 1.1](../../LICENSE), as the rest of this repository.
