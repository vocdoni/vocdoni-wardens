# Voting

A voter builds a ballot, signs it with the voter key and sends it to the hub, which stores it in its queue and later has the wardens acknowledge it in a batch. The SDK does the first part in `castBallot` and follows the rest with `waitForBallotStatus`. It needs a signer (the voter's ML-DSA-65 key) and the [trusted-wardens list](trust.md); the key set, the policy and the census weight are checked against the list and the organizer's signature before anything is built.

```typescript
import { LocalSigner, WardensSDK } from '@vocdoni/wardens-sdk';

const voterKey = await LocalSigner.generate();
const sdk = new WardensSDK({ hubUrl, trustedWardens, signer: voterKey });
await sdk.init();

console.log('voter id', await sdk.voter.getVoterId()); // what a census lists

const cast = await sdk.castBallot(
  { electionId, votes: [1, 0] },
  { onProgress: p => console.log(p.stage) }
);
console.log(cast.status, cast.receipt); // 'queued' { electionId, pkgDigest, paramsHex }
const logged = await sdk.waitForBallotStatus(electionId, cast.pkgDigest);
console.log(logged.status, logged.batchNo, logged.certified); // 'logged' 3 true
```

`votes` has one value per field of the election's ballot mode (`encodeAnswers` gives them for a description's layout). Values are integers (`number` or `bigint`); a ballot the mode refuses (a value out of range, the wrong count, sums out of bounds) is a `BallotRuleError` before anything is proven or sent. The SDK fetches the policy from the hub, checks it against the signed params, reads the voter's weight from the served census (or from `weight` in the config, or the credential) and proves the ballot in the `work` worker; `onProgress` reports `key-set`, `policy`, `weight`, `building`, `proving`, `signing` and `submitting`. Proving takes seconds, so show the progress.

| Config field | Meaning |
|---|---|
| `credential` | CSP elections: the 3,381-byte credential |
| `weight` | Census elections: the census weight; default: read from the census |
| `policy` | The policy bytes; default: fetched from the hub. Checked against the signed params either way. |
| `expectedParamsHex`, `expectedOrganizerKey` | Pin the election: refuse params or an organizer other than these |
| `allowThetaOne` | Accept a committee threshold of 1 |

`status` of the result is `queued` (the hub stored it; nothing is certified yet), or `logged` when the hub already logged the same ballot (q trusted wardens signed a custody certificate over it, which the SDK checked). Until `waitForBallotStatus` reports `logged` with `certified: true`, show the voter that the ballot is not stored by the wardens yet. A queued ballot can still be `refused` (the election closed before it was logged, or the wardens refused it): the status says why in `refused.reason`. The receipt is `{ electionId, pkgDigest, paramsHex }`; keep it, since it is how the voter checks the ballot later ([Verify](verify.md#checking-a-receipt)).

## Recovery with `onBuilt`

Once a ballot is signed, a failure may leave it delivered or not. `onBuilt` is awaited once per signed ballot, before its first POST, and is the place to store it:

```typescript
import { BallotSubmissionError, WardensSDK, serializeReceipt } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

let receiptJson = '';
try {
  await sdk.castBallot(
    { electionId, votes: [1, 0] },
    {
      onBuilt: ballot => {
        receiptJson = serializeReceipt(ballot.receipt); // write it to durable storage here
      },
    }
  );
} catch (err) {
  if (err instanceof BallotSubmissionError) {
    // A signed ballot exists. `unknown` means a POST may have reached the hub.
    const info = await sdk.waitForBallotStatus(err.receipt.electionId, err.receipt.pkgDigest, {
      timeoutMs: 120_000,
    });
    console.log(err.outcome, info.status);
  } else {
    throw err;
  }
}
console.log(receiptJson.length);
```

If `onBuilt` throws, the cast stops before anything is sent. `BallotSubmissionError` has `receipt`, `castAt`, `recast`, `outcome` (`not_submitted` or `unknown`) and a `cause`. With `unknown`, follow the ballot by its digest with `waitForBallotStatus`; do not build the vote again unless you mean to revote. Before a ballot is signed, an abort rejects with the signal's reason.

To send a ballot later, or from another place than where it was built, split the call:

```typescript
import { parseBuiltBallot, serializeBuiltBallot, WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();

const built = await sdk.voter.buildBallot({ electionId, votes: [0, 1] });
const stored = serializeBuiltBallot(built); // JSON text; see "The private envelope"
const result = await sdk.voter.submitBallot(await parseBuiltBallot(stored));
console.log(result.status);
```

`submitBallot` sends one ballot as a batch of its own and never signs again. It checks the envelope against the receipt first and refuses one that does not match.

## Revotes

A voter may vote again; the ballot with the latest signed cast time counts, and the earlier ones are `superseded`. The cast time comes from the SDK's `clock`. If the hub refuses a ballot because the voter has an earlier ballot with a later cast time (`CastAtBehind`, a device clock behind), `castBallot` signs once more at the later time and submits that. `CastResult.recast` is true then, and the receipt is the recast ballot's. `submitBallot` never re-signs: it throws a `BallotError` with `reason: 'cast_at_bound'` and `min`, the earliest acceptable time. A `min` more than 300 seconds past the clock or past the election's end is refused unsigned.

Ordering is by cast time, not by arrival. Two ballots of one voter with the same cast time rank by their place in the log.

## Signers

Any `WardensSigner` can sign: a `LocalSigner`, a hardware device, a remote service.

```typescript
import {
  checkSignRequest,
  type SignRequest,
  type WardensSigner,
} from '@vocdoni/wardens-sdk';

declare const device: { publicKey(): Promise<Uint8Array>; sign(message: Uint8Array): Promise<Uint8Array> };

const deviceSigner: WardensSigner = {
  algorithm: 'ML-DSA-65',
  getPublicKey: () => device.publicKey(),
  async sign(request: SignRequest) {
    const info = await checkSignRequest(request); // what this request signs, checked in WASM
    if (info.purpose !== 'ballot') throw new Error('this device signs ballots only');
    return device.sign(request.message);
  },
};
console.log(deviceSigner.algorithm);
```

The SDK builds every request, checks it itself and verifies the returned signature before it uses it, so a faulty signer cannot get a ballot accepted with another signature. But approving a ballot is blind: the signature binds the package digest, the election and the cast time, not the choices a page shows. `checkSignRequest` returns the purpose, election id, voter id, weight, cast time and package digest a request commits to, so a device can show those to its owner and refuse other purposes. The votes never reach the signer.

## CSP credentials

In a CSP election a credential service signs a credential for each voter it admits; the voter proves eligibility with it. The service uses `sdk.csp` with its own signer:

```typescript
import { LocalSigner, WardensSDK } from '@vocdoni/wardens-sdk';

const cspKey = await LocalSigner.generate();
const csp = new WardensSDK({ hubUrl, signer: cspKey });
await csp.init();

const voterId = '0x' + '44'.repeat(32);
const credential = await csp.csp.issueCredential({ electionId, voterId, weight: 1 });
const weight = await csp.csp.verifyCredential(credential, {
  cspPublicKey: await cspKey.getPublicKey(),
  electionId,
  voterId,
});
console.log(credential.length, weight); // 3381 1n
```

The credential signs the election id, the voter id and the weight. The service decides who is admitted (an allowlist, an email code, a password); that check is the service's, in front of `issueCredential`. A voter casts with `credential` in the ballot config. The credential is bound to one election and one voter, and the hub refuses a weight or a voter cap that does not match.

## The private envelope

`BuiltBallot.envelope` holds the ballot's full package, including the delivery ciphertexts that only the wardens may open. Treat it as private: do not log it, publish it or give it to a party that should not learn it. A ballot that was built but not sent can be stored with `serializeBuiltBallot`; the JSON holds the envelope. The receipt holds none of it and is safe to share with whoever you want to prove your vote to.

## Statuses

`getBallotStatus`, `watchBallotStatus` and `waitForBallotStatus` follow a ballot by its digest.

| `status` | Meaning |
|---|---|
| `unknown` | The hub has not seen the package |
| `queued` | Stored in the hub's queue; `queue.ahead` bounds the ballots before it, `queue.blocked` says what holds it up (`committee`, `heldCaps`) |
| `refused` | Dropped from the queue without being logged; `refused.reason` says why (`ElectionClosed`, `CustodyRefused`, `QuarantineFull`, `CastAtBehind`, ...) |
| `quarantined` | Held by the hub while a warden's objection is settled |
| `rejected` | Refused; `rejectedBy` is the index of the warden that rejected it |
| `logged` | In the log under a custody certificate |
| `superseded` | A later ballot of the same voter replaced it |
| `excluded` | Left out of the counted set by an exclusion |
| `counted` | Final for its voter and in the counted set, after the election finished |

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();

const info = await sdk.waitForBallotStatus(electionId, pkgDigest, {
  target: 'counted',
  timeoutMs: 600_000,
});
console.log(info.status, info.certified, info.trust); // 'counted' true 'hub'
```

The wait polls after the hub's `queue.retryAfterMs`, never sooner than `pollIntervalMs` (default 250 ms) nor later than 10 s (without a hint from `pollIntervalMs`, doubling up to 10 s), and ends at the target or a final fate (`rejected`, `refused`, `superseded`, `excluded`). The fate comes from the hub. `certified` is true when the SDK checked the batch's custody certificate for this digest against your list; `certify: false` skips that and the list. `trust` stays `hub`: `counted` is the hub's statement. To check it, use `checkReceipt` or `verifyElection` with the receipt.
