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
| `tally` | Decimal strings, computed by the check: per field for a stock election, per packed lane for a verified one (`organizer.waitForResult` decodes lanes into fields) |
| `verifiedElection` | Whether the authenticated params say the election is verified |
| `consistency`, `partials`, `excludedCount` | What the check found about the sums and the exclusions |
| `checkKind` | `full`, `fullWithProofs` or `light` |
| `ballotProofsChecked` | Whether every ballot proof was checked |
| `receipt` | The fate of the package you asked about; read it only when the verdict is `verified` |
| `trustSource`, `trustListSha256` | Which list the check used, and its fingerprint |
| `bytesReceived`, `error` | The download size, and a message for `refuted` and `incomplete` |

A report belongs to the run that produced it. Do not show it next to another hub, election, trusted list or proof option.

| `verdict` | Meaning |
|---|---|
| `verified` | Every check passed on the data the hub served. |
| `refuted` | The data is wrong: a signature, a chain, a sum or the tally does not check. |
| `incomplete` | The check could not finish (network, a size limit, a missing policy, a trap). It says nothing about the election. |
| `notClosed` | The election has no manifest yet, or is not tallied. |
| `cancelled` | The `signal` was aborted. |

`checkBallotProofs: true` also checks every ballot's validity proof of a verified election. It is much slower and has a lower size limit.

## Checking a receipt

A receipt is `{ electionId, pkgDigest, paramsHex }`, the file the voting application saved (`castBallot` returns one, and `onBuilt` hands it over before the first send).

```typescript
import { readFile } from 'node:fs/promises';
import { WardensSDK, parseReceipt } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();

const saved = parseReceipt(await readFile('receipt.json', 'utf8'));
const light = await sdk.checkReceipt(saved); // verified elections only
const full = await sdk.verifyElection(saved.electionId, { receipt: saved }); // any election
console.log(light.receipt?.counted, full.receipt);
```

| Check | Reads | Tells you |
|---|---|---|
| `checkReceipt` (light) | The proofs for one package, not the log | Whether the package is in the counted set. Needs fewer than r dishonest wardens, and cannot tell why a ballot is not counted. A missing proof is `incomplete`. |
| `verifyElection` with `receipt` | The whole election | The fate of the package: `logged`, `finalForVoter`, `excluded`, `counted`, with its batch and position. |

A whole `Receipt` pins the election to the params in it: if the hub serves other params the report is `refuted`. A bare digest is an unpinned lookup, so use it only when you have nothing else. The hub sees which receipt you ask about and from which address; the SDK sends nothing to anyone else.

## Size limits

Before a run the SDK reads the election's size from the JSON API (reported by the hub) and refuses above 100,000 ballots, or 2,000 with `checkBallotProofs`, with a `VerificationLimitError`:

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

`wardens-cli` runs the same verifier natively, without the limits, for large elections and for an independent check.

```sh
wardens-cli verify election --hub http://localhost:8700 --trusted trusted.txt --election <id> [--proofs]
wardens-cli verify receipt  --hub http://localhost:8700 --trusted trusted.txt --receipt receipt.json
```

It prints the report as JSON. The exit code is 0 for `verified`, 1 for `refuted` and 2 for anything else. Build it with `cargo build --release -p wardens-cli`; the Docker image includes it ([Docker test network](../../../README.md#docker-test-network)).
