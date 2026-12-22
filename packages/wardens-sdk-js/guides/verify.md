# Verifying

`sdk.verifyElection(id, options)` re-checks a whole election and `sdk.checkReceipt(receipt)` re-checks one ballot. Both need a trusted-wardens list (see [Trust](trust.md)), run in a worker of the WASM runtime, and resolve with a report whatever the outcome. Neither throws because a hub is wrong: a wrong hub gives `refuted`.

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();

const controller = new AbortController();
const report = await sdk.verifyElection(electionId, {
  checkBallotProofs: false,
  signal: controller.signal,
  onProgress: p => console.log(p.phase, `${p.batchesDone}/${p.batchesTotal}`, p.proofsChecked),
});
console.log(report.verdict, report.state, report.tally);
```

## The report

`Report` is the type of the Rust crate that does the work. The fields you read first:

| Field | Meaning |
|---|---|
| `verdict` | `verified`, `refuted`, `incomplete`, `notClosed` or `cancelled` (below) |
| `state` | `finished`, or `failed_inconsistent` when the check proved that the election failed. Read it: a `verified` failure is a verified outcome without a tally. |
| `tally` | Decimal strings, computed by the check: per packed lane of the ballot policy ([decoded below](#the-fields-of-an-election)) |
| `consistency`, `partials`, `excludedCount` | What the check found about the sums and the exclusions |
| `checkKind` | `full`, `fullWithProofs` or `light` |
| `ballotProofsChecked` | Whether every ballot proof was checked |
| `bodiesBoundByFreeze` | Whether the freeze binds the counted bodies; `false` for an election frozen before protocol 14, which also adds `BODIES_NOT_BOUND_BY_FREEZE` (`'bodies not bound by the freeze'`) to `warnings` |
| `warnings` | What the verdict does not cover, such as `BALLOT_PROOFS_NOT_CHECKED` (`'ballot proofs not checked'`) |
| `receipt` | The fate of the package you asked about; read it only when the verdict is `verified` |
| `trustSource`, `trustListSha256` | Which list the check used, and its fingerprint |
| `bytesReceived`, `error` | The download size, and a message for `refuted` and `incomplete` |
| `errorCode` | `receipt_params_mismatch` when the receipt's params are not the election's (below); `body_missing` when the hub serves no body for a counted package, `complaint_missing` (`incomplete`) when no listing of an excluded package serves its signed complaint, `substituted` when it serves a body other than the one counted; otherwise `null` |

A report belongs to the run that produced it. Do not show it next to another hub, election, trusted list or proof option.

| `verdict` | Meaning |
|---|---|
| `verified` | Every check passed on the data the hub served. |
| `refuted` | The data is wrong: a signature, a chain, a sum or the tally does not check. |
| `incomplete` | The check could not finish (network, a size limit, a missing policy, a trap). It says nothing about the election. |
| `notClosed` | The election has no manifest yet, or is not tallied. |
| `cancelled` | The `signal` was aborted. |

`checkBallotProofs: true` also checks every ballot's validity proof. Each proof adds about 340 kB to download (`PROOF_BYTES_PER_BALLOT`) and about 9 ms of work on a desktop (`PROOF_MS_PER_BALLOT`, more on a phone), so the check has a lower size limit, so it is off by default in the browser; a `verified` report without it carries the warning `ballot proofs not checked`: every other check passed, but each ballot's validity rests on the hub and the wardens that checked it. Show the warning with the verdict. With `checkBallotProofs: true` and no policy served (an election finished before policies were stored), the run is `incomplete`. `wardens-cli verify election` checks the proofs unless `--no-proofs`.

## The fields of an election

An election packs the ballot's fields into lanes: `numFields` and `maxValue` in its params, and every tally, are the lanes'. The ballot policy the hub serves states the real fields and rules. `decodeTally` unpacks a lane tally with it, in WASM:

```typescript
const report = await sdk.verifyElection(electionId);
if (report.verdict === 'verified' && report.tally && report.paramsDigest) {
  const decoded = await sdk.verifier.decodeTally(electionId, report.tally, {
    paramsDigest: report.paramsDigest,
  });
  console.log(decoded?.fields, decoded?.policy.mode.numFields, decoded?.authenticated);
}
```

A policy binds exactly one set of params, the ones `paramsDigest` names. Given a report's `paramsDigest`, `decodeTally` throws `VerificationError` unless the policy is of those params, so the fields are as trusted as the report (after a self-consistency run, that is the hub's word). Without it, as for a tally read from `sdk.api`, the result has `authenticated: false`: reported by the hub. It resolves with `null` when the hub serves no policy. To read the fields per layout of the election's description, use `decodeTally` of [descriptions](descriptions.md).

`sdk.verifier.describePolicy(electionId)` gives the policy alone, as the hub serves it: `mode` (the number of fields, the value range, unique values, the cost exponent and sum bounds, weighting), `maxWeight`, the `packing` and the `paramsDigest` to compare.

## Checking a receipt

A receipt is `{ electionId, pkgDigest, paramsHex }`, the file the voting application saved (`castBallot` returns one, and `onBuilt` hands it over before the first send). `serializeReceipt` writes it; `parseReceipt` reads it as strictly as `wardens-cli`: exactly those keys, lowercase hex, and params that decode and name the election (checked in WASM). It throws `ReceiptError` otherwise.

```typescript
import { readFile } from 'node:fs/promises';
import { WardensSDK, parseReceipt } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();

const saved = await parseReceipt(await readFile('receipt.json', 'utf8'));
const light = await sdk.checkReceipt(saved);
const full = await sdk.verifyElection(saved.electionId, { receipt: saved }); // any election
console.log(light.receipt?.counted, full.receipt);
```

| Check | Reads | Tells you |
|---|---|---|
| `checkReceipt` (light) | The proofs for one package, not the log | Whether the package is in the counted set. Needs fewer than r dishonest wardens, and cannot tell why a ballot is not counted. A missing proof is `incomplete`. |
| `verifyElection` with `receipt` | The whole election | The fate of the package: `logged`, `finalForVoter`, `excluded`, `counted`, with its batch and position. |

A whole `Receipt` pins the election to the params in it. If they are not the params the trusted wardens and the organizer signed, the report is `incomplete` with `errorCode: 'receipt_params_mismatch'` (`isReceiptParamsMismatch(report)`): the receipt does not match the election. It is never `refuted`, since a receipt is unsigned and anyone can write one. A bare digest is an unpinned lookup, so use it only when you have nothing else. The hub sees which receipt you ask about and from which address; the SDK sends nothing to anyone else.

## Size limits

In a browser, before a run, the SDK reads the election's size from the JSON API (reported by the hub) and refuses above 100,000 ballots, or 2,000 with `checkBallotProofs`, with a `VerificationLimitError`. Node has no limit; the check is then bounded by the process's memory.

```typescript
import { VerificationLimitError, WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();
try {
  await sdk.verifyElection(electionId);
} catch (err) {
  if (err instanceof VerificationLimitError) {
    console.log(`${err.plan.ballotCount} ballots; run: ${err.plan.cliCommand}`);
  } else {
    throw err;
  }
}
```

`planVerification(sdk.api, hubUrl, electionId)` gives the same plan without running the check, to show the cost first. The limits are about a browser tab's memory; the log is streamed, about 100 bytes per ballot are kept and every logged package is downloaded (SPEC.md section 15.5 has the figures).

## Native check

`wardens-cli` runs the same verifier natively, for large elections and for an independent check.

```sh
wardens-cli verify election --hub https://hub.example.org --trusted trusted.txt --election <id> [--proofs]
wardens-cli verify receipt  --hub https://hub.example.org --trusted trusted.txt --receipt receipt.json
```

It prints the report as JSON. The exit code is 0 for `verified` (for a receipt: verified and counted), 1 for `refuted`, 3 for a verified check whose receipt is not counted, and 2 for anything else. Build it with `cargo build --release -p wardens-cli`; the Docker image includes it ([Docker test network](../../../README.md#docker-test-network)).
