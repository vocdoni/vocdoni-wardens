# Trust

A hub is untrusted. It stores the log and serves it, but a wrong hub could show a different tally, drop ballots or invent wardens. The SDK therefore checks what the hub serves against a list of wardens that you supply, the trusted-wardens list, and it labels every answer by where it came from.

## The list

One warden per line, `<SLH-DSA public key hex> <display name>`. Blank lines and lines that start with `#` are ignored. The wardens and the Rust SDK read the same file.

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens });
await sdk.init();
console.log(sdk.trust); // source, number of wardens, sha256 of the list's exact text
```

Take the list from the election's organizer or from the wardens themselves, over a channel that is not the hub. A list fetched from the hub you are checking proves nothing. `init()` checks the list's syntax and throws `TrustAnchorError` with `reason` `malformed` or `empty`. The SDK never falls back to another list: without one, the calls below throw `TrustAnchorError` `missing`.

`trustSource` says where the list came from and is shown in reports: `user` (default) for a list a person supplied, `config` for one the application's operator supplied.

## Which calls need it

| Call | Rule |
|---|---|
| `sdk.api.*` | None. Reported by the hub. |
| `prepareElection`, `submitElection`, `createElection`, `waitForReady` | The list. The committee and the key set are checked against it. |
| `buildBallot`, `submitBallot`, `castBallot` | The list. The key set, the policy and the census weight are checked first, and the batch's custody certificate after. |
| `getBallotStatus`, `watchBallotStatus`, `waitForBallotStatus` | The list, to check the custody certificate of a logged ballot. `certify: false` skips the check and the list. |
| `verifyElection`, `checkReceipt` | The list. `verifyElection` alone may run a self-consistency check without one. |
| `describePolicy`, `decodeTally` | None: the hub's policy, decoded. `decodeTally` with a verified report's `paramsDigest` accepts only a policy of those params. |
| `waitForResult` | The list only with `verify` (and for the decoded `fieldTally`). Otherwise the result is the hub's statement. |
| `closeElection`, `extendTallyDeadline`, `watchElection` | None. They trust no warden. |
| `sdk.csp`, `LocalSigner`, `checkSignRequest`, `parseReceipt` | None. |

A call that needs the list and has none throws before any hub data is used. A call with a wrong list fails or reports `refuted`: a key set that does not carry q signatures of listed wardens is not accepted.

## What "verified" means

Three words appear in results and they are not interchangeable.

| Where | Value | Meaning |
|---|---|---|
| `Report.verdict` | `verified` | Every check passed on the data the hub served, against your list. |
| `ElectionResultInfo.trust` | `verified` | `waitForResult({ verify: true })` ran a check that returned `verified` with a list, and its tally equals the published one. |
| any `trust` field | `hub` | This is what the hub states. Nothing was checked. |

`ElectionStateInfo.trust` and `BallotStatusInfo.trust` are always `hub`. Only `BallotStatusInfo.certified` says that the SDK checked a custody certificate for the ballot.

## Self-consistency

Without a list you can still ask the verifier whether the hub agrees with itself:

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl });
await sdk.init();
const report = await sdk.verifyElection(electionId, { selfConsistency: true });
console.log(report.verdict, report.trustSource); // 'verified' 'hub'
```

The check uses the warden list the hub itself serves (`GET /v1/wardens`), so a hub that invented its wardens passes it. The report has `trustSource: 'hub'` and no list fingerprint. Never present it as a verification: say that the hub is consistent with its own list. The SDK refuses `selfConsistency` while a list is configured (`TrustAnchorError` `hub_not_allowed`), so a configured list is never swapped for the hub's, and refuses it on every call but `verifyElection` and `waitForResult({ verify })`.

## Who else is trusted

- The organizer's key signs the election's params. The SDK checks the signature, not that the key belongs to the person you think; pin it with `expectedOrganizerKey` in a ballot config or `expectedParamsHex` where you know them.
- The code of the page or package that runs the SDK. A pinned `.wasm` shows that the SDK runs the binary it was built with, not that the code that served it was honest. For independence, build the SDK yourself or run [the native check](verify.md#native-check).
- A ballot receipt is evidence only for the voter who kept it. The hub sees which receipt you check, and from which address.

[SPEC.md section 15](../../../SPEC.md#15-trust-model-and-limits) states the protocol's own trust model.
