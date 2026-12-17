# Organizer

An organizer creates an election, waits for its wardens, closes it and reads the result. It needs a signer (the organizer's ML-DSA-65 key) and the [trusted-wardens list](trust.md). The hub must list the organizer's public key in `--organizers`, unless it runs with `--allow-any-organizer` (tests only).

```typescript
import { LocalSigner, WardensSDK } from '@vocdoni/wardens-sdk';

const organizerKey = await LocalSigner.generate();
const organizer = new WardensSDK({ hubUrl, trustedWardens, signer: organizerKey });
await organizer.init();

const { electionId, paramsHex } = await organizer.createElection({
  nu: 3,
  theta: 2,
  quorumQ: 2,
  end: new Date(Date.now() + 24 * 3600_000),
  eligibility: { type: 'census', voters: [{ voterId: '0x' + '11'.repeat(32), weight: 1 }] },
  ballot: { type: 'stock', numFields: 2, maxValue: 1 },
});
await organizer.waitForReady(electionId);
```

`LocalSigner.generate()` makes a key whose seed never leaves the runtime; `LocalSigner.fromSeed(seed)` restores one, and `exportSeed()` works only for a key made with `{ extractable: true }`. Any `WardensSigner` works instead: the SDK builds each request, checks it, and asks the signer for a signature, which it verifies before use.

## The config

| Field | Meaning |
|---|---|
| `nu`, `theta`, `quorumQ` | Committee size ν, threshold θ and custody quorum q. |
| `committee` | Warden ids. Default: the hub's connected wardens that are in your list, ascending, the first ν. |
| `allowThetaOne` | A θ of 1 lets one warden see every vote; refused unless true. |
| `start`, `end` | A `Date` or unix seconds. `start` defaults to the clock. The window is at most 366 days. |
| `eligibility` | `{ type: 'census', voters }`, each voter a `voterId` or a `publicKey` with a `weight` (default 1), or `{ type: 'csp', cspPublicKey, maxVoters }`. |
| `ballot` | `{ type: 'stock', numFields, maxValue }` or `{ type: 'verified', mode, maxWeight }`. |

Numbers above 2^53 are `bigint`; a bad value is an `InvalidInputError` before anything is signed or sent. The returned `params` hold every field of the signed params with u64 values as `bigint`.

A stock election takes a sum of each field. A verified election also proves each ballot follows a `BallotMode` (value range, uniqueness, cost) in zero knowledge; it needs a policy file on the hub and the wardens, below.

## Following an election

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();

for await (const s of sdk.organizer.watchElection(electionId, { timeoutMs: 600_000 })) {
  console.log(s.state, s.failure); // ends after a terminal state
}
```

`waitForReady` polls until the key set is ready (default 120 s), checks it against your list and the organizer's signature, and throws `ElectionFailedError` if the election failed. Pass `expectedParamsHex` to pin the params you expect; without it the SDK pins those it created, if it created the election. `waitForResult` polls until the tally (default 300 s); `{ verify: true }` also runs a full check, and `result.trust` is `verified` only if that check passed with your list and its tally equals the published one.

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

await sdk.closeElection(electionId); // once the key set is ready
const result = await sdk.waitForResult(electionId, { verify: true, timeoutMs: 600_000 });
console.log(result.trust, result.tally, result.fieldTally);
```

`tally` is as published (per field, or per packed lane for a verified election). `fieldTally` is the per-field result of a verified election, decoded in WASM with the authenticated policy; it is `null` for a stock election and without a list. `closeElection` refuses a key that is not the election's organizer (`InvalidInputError` `not_organizer`), and a clock before the election's start (`before_start`). After a lost answer it reads the state first and does not send a second close. `extendTallyDeadline(id, date)` moves the tally deadline, at most 24 hours after the close or the end.

## A verified election and its policy

A verified election needs an unsigned policy file, `<electionId>.policy`, in the policy directory of the hub and of every committee warden (`--policy-dir`) before the election is created. The SDK builds the file; you put it where the binaries read it, through `installPolicy`:

```typescript
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { WardensSDK, type BallotMode } from '@vocdoni/wardens-sdk';

const mode: BallotMode = {
  numFields: 3,
  minValue: 0n,
  maxValue: 5n,
  uniqueValues: false,
  costExponent: 1,
  maxValueSum: 15n,
  minValueSum: 0n,
  costFromWeight: false,
  weighted: true,
};
const policyDirs = ['/srv/hub/policies', '/srv/w1/policies', '/srv/w2/policies', '/srv/w3/policies'];

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

const created = await sdk.createElection(
  {
    nu: 3,
    theta: 2,
    quorumQ: 2,
    end: new Date(Date.now() + 3600_000),
    eligibility: { type: 'census', voters: [{ voterId: '0x' + '22'.repeat(32), weight: 2 }] },
    ballot: { type: 'verified', mode, maxWeight: 4 },
  },
  {
    installPolicy: async policy => {
      for (const dir of policyDirs) await writeFile(join(dir, policy.fileName), policy.bytes);
    },
    onProgress: stage => console.log(stage),
  }
);
console.log(created.electionId);
```

`installPolicy` is called with a copy of the policy after the SDK prepared the election and before it signs anything. It can write files, call a deployment API or ask an operator. The SDK then polls `GET /v1/elections/{id}/policy` every second (`policyTimeoutMs`, default 30 s, `WaitTimeoutError` `policy`) until the hub serves it, compares the served bytes with the ones it built (`VerificationError` `policy_mismatch` if they differ), waits `wardenPolicyDelayMs` (10 s, about two warden rescans at the default period; a heuristic, not an acknowledgement) and only then signs and sends. A warden that has not loaded the file cannot serve the election: raise the delay if your wardens rescan more slowly.

`onProgress` receives `policy-install`, `policy-wait`, `warden-delay`, `signing` and `submitting`. The policy and its digests are on `PreparedElection.policy` (`fileName`, `bytes`, `sha256`, `rulesDigest`, `policyDigest`).

## Prepare and submit

`createElection` is `prepareElection` plus `submitElection`. Split them to keep a draft:

```typescript
import { parsePreparedElection, serializePreparedElection, WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

const prepared = await sdk.organizer.prepareElection({
  nu: 3,
  theta: 2,
  quorumQ: 2,
  end: new Date(Date.now() + 3600_000),
  eligibility: { type: 'csp', cspPublicKey: '0x' + 'ab'.repeat(1952), maxVoters: 1000 },
  ballot: { type: 'stock', numFields: 1, maxValue: 3 },
});
const draft = serializePreparedElection(prepared); // JSON text: store it durably

const again = await parsePreparedElection(draft);
const created = await sdk.organizer.submitElection(again);
console.log(created.electionId, prepared.electionId);
```

The draft has the params, the census and the policy bytes. `submitElection` re-derives every field of it in WASM and refuses a draft in which anything differs (`prepared_mismatch`, with the path) or whose organizer is not the signer's. It signs and sends.

## After a lost answer

If the connection fails after the POST was sent, the election may exist. The SDK then throws `ElectionSubmissionError`, whose `outcome` is:

| `outcome` | Meaning | What to do |
|---|---|---|
| `not_submitted` | Only refusals came back (a hub error, a busy hub out of retries). | Fix the cause and submit the same draft again. |
| `unknown` | An attempt got no answer, or you aborted after the first POST. | Check the election: `waitForReady(electionId, { expectedParamsHex: paramsHex })`. If it is ready the election exists with the params you signed; if the hub says it does not exist, submit the draft again. |

The error carries `electionId` and `paramsHex`; `onPrepared` hands you the same draft before anything is sent, so you can store it first:

```typescript
import {
  ElectionSubmissionError,
  serializePreparedElection,
  WardensSDK,
} from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

let draft = '';
try {
  await sdk.createElection(
    {
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + 3600_000),
      eligibility: { type: 'census', voters: [{ voterId: '0x' + '33'.repeat(32) }] },
      ballot: { type: 'stock', numFields: 1, maxValue: 1 },
    },
    { onPrepared: async prepared => void (draft = serializePreparedElection(prepared)) }
  );
} catch (err) {
  if (err instanceof ElectionSubmissionError && err.outcome === 'unknown') {
    await sdk.waitForReady(err.electionId, { expectedParamsHex: err.paramsHex });
  } else {
    throw err;
  }
}
console.log(draft.length);
```

A resend that the hub answers with `ElectionExists` is checked: if the stored params equal yours, it is a success; other params signed by your key are `not_submitted` with a `VerificationError` `params_mismatch`. Resubmitting a saved draft whose first send had an unknown outcome throws that `ElectionExists` as `not_submitted`; recover with `waitForReady` as above.

## Cancelling

Every call takes `signal`. Before the first POST an abort rejects with `signal.reason`. After it, the call rejects with `ElectionSubmissionError` `unknown` and the reason as `cause`, since the hub may have received the election. `installPolicy`, `onPrepared` and the signer's `sign` are cancelled along with the call.
