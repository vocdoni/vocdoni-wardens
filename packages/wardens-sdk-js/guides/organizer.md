# Organizer

An organizer creates an election, waits for its wardens, closes it and reads the result. It needs a signer (the organizer's ML-DSA-65 key) and the [trusted-wardens list](trust.md). The hub must list the organizer's public key in `--organizers`, unless it runs with `--allow-any-organizer` (tests only).

```typescript
import { LocalSigner, WardensSDK, modeOfLayout } from '@vocdoni/wardens-sdk';

const organizerKey = await LocalSigner.generate();
const organizer = new WardensSDK({ hubUrl, trustedWardens, signer: organizerKey });
await organizer.init();

const yes = { title: 'Yes', description: '' };
const no = { title: 'No', description: '' };
const { electionId, paramsHex } = await organizer.createElection({
  nu: 3,
  theta: 2,
  quorumQ: 2,
  end: new Date(Date.now() + 24 * 3600_000),
  eligibility: { type: 'census', voters: [{ voterId: '0x' + '11'.repeat(32), weight: 1 }] },
  ballot: { mode: modeOfLayout({ type: 'single', options: [yes, no] }) },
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
| `ballot` | `{ mode, maxWeight }`: the `BallotMode` every ballot proves it follows and the largest voter weight (default 1). With `metadata`, `mode` defaults to its layout's. |
| `metadata` | A description ([descriptions](descriptions.md)); `createElection` only. |

Numbers above 2^53 are `bigint`; a bad value is an `InvalidInputError` before anything is signed or sent. The returned `params` hold every field of the signed params with u64 values as `bigint`.

Every election is verified: each ballot carries a proof that it follows the mode (value range, sum bounds, uniqueness, cost), which the hub, every warden and any verifier check. The SDK builds the election's ballot policy from `mode` and `maxWeight` and sends it with the create request; the hub serves it and every warden checks it against the signed params before it keys the election. A mode whose packing needs more than 24 lanes is refused (`InvalidInputError` `ballot`) before anything is signed.

## Following an election

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();

for await (const s of sdk.organizer.watchElection(electionId, { timeoutMs: 600_000 })) {
  console.log(s.state, s.failure); // ends after a terminal state
}
```

`waitForReady` polls until the key set is ready (default 120 s), checks it against your list and the organizer's signature, and throws `ElectionFailedError` if the election failed. Pass `expectedParamsHex` to pin the params you expect; without it the SDK pins those it created, if it created the election. `waitForResult` polls until the tally (default 300 s); `{ verify: true }` also runs a full check, and `result.trust` is `verified` only if that check passed with your list and its tally equals the published one. `verified` covers the count; it covers the ballot proofs only if `result.report.ballotProofsChecked`, so pass `{ verify: { checkBallotProofs: true } }` to check them too.

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

await sdk.closeElection(electionId); // once the key set is ready
const result = await sdk.waitForResult(electionId, { verify: true, timeoutMs: 600_000 });
console.log(result.trust, result.tally, result.fieldTally);
```

`tally` is as published: the policy's packed lanes. `fieldTally` is the per-field result, decoded in WASM with the authenticated policy; it is `null` without a list. To read it per layout (shares, points, "did not approve"), use `decodeTally` with the election's description ([descriptions](descriptions.md)). `closeElection` refuses a key that is not the election's organizer (`InvalidInputError` `not_organizer`), and a clock before the election's start (`before_start`). After a lost answer it reads the state first and does not send a second close. `extendTallyDeadline(id, date)` moves the tally deadline, at most 24 hours after the close or the end.

## Ballot modes and layouts

`modeOfLayout(layout)` gives the mode of one of the four description layouts, as SPEC.md 4.5 defines it: `single` (one of 2 to 12 options, or the blank option), `multiple` (`min` to `max` options), `ranked` (every option ordered: Borda points) and `yesno` (any of 2 to 64 statements). It refuses a layout outside its bounds (`InvalidInputError` `layout`). Any other `BallotMode` works too, without a description:

```typescript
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

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

const created = await sdk.createElection(
  {
    nu: 3,
    theta: 2,
    quorumQ: 2,
    end: new Date(Date.now() + 3600_000),
    eligibility: { type: 'census', voters: [{ voterId: '0x' + '22'.repeat(32), weight: 2 }] },
    ballot: { mode, maxWeight: 4 },
  },
  { onProgress: stage => console.log(stage) }
);
console.log(created.electionId);
```

`onProgress` receives `signing` and `submitting`. The policy and its digests are on `PreparedElection.policy` (`bytes`, `sha256`, `rulesDigest`, `policyDigest`).

## Prepare and submit

`createElection` is `prepareElection` plus `submitElection`. Split them to keep a draft:

```typescript
import {
  modeOfLayout,
  parsePreparedElection,
  serializePreparedElection,
  WardensSDK,
} from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

const statements = ['Budget', 'Statutes'].map(title => ({ title, description: '' }));
const prepared = await sdk.organizer.prepareElection({
  nu: 3,
  theta: 2,
  quorumQ: 2,
  end: new Date(Date.now() + 3600_000),
  eligibility: { type: 'csp', cspPublicKey: '0x' + 'ab'.repeat(1952), maxVoters: 1000 },
  ballot: { mode: modeOfLayout({ type: 'yesno', statements }) },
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
  modeOfLayout,
  serializePreparedElection,
  WardensSDK,
} from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

const mode = modeOfLayout({ type: 'ranked', options: ['A', 'B', 'C'].map(title => ({ title, description: '' })) });
let draft = '';
try {
  await sdk.createElection(
    {
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + 3600_000),
      eligibility: { type: 'census', voters: [{ voterId: '0x' + '33'.repeat(32) }] },
      ballot: { mode },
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

Every call takes `signal`. Before the first POST an abort rejects with `signal.reason`. After it, the call rejects with `ElectionSubmissionError` `unknown` and the reason as `cause`, since the hub may have received the election. `onPrepared` and the signer's `sign` are cancelled along with the call.
