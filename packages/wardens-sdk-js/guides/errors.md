# Errors

Every error the SDK throws is a `WardensError` with a string `code` and a `retryable` flag (the same call may succeed later). Its `message` is written by the SDK and never carries text from a hub. Text a hub sent (`detail`, `body`) stays on the error object, cut at 512 characters, and is never logged. An aborted `signal` rejects with its own reason.

```typescript
import { ExplorerApiError, WardensError, WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl });
try {
  await sdk.api.elections.get(electionId);
} catch (err) {
  if (err instanceof ExplorerApiError && err.notFound) {
    console.log('no such election');
  } else if (err instanceof WardensError && err.retryable) {
    console.log('try again later', err.code);
  } else {
    throw err;
  }
}
```

## Classes

| Class (`code`) | Fields | When, and what to do |
|---|---|---|
| `ConfigError` (`CONFIG`) | | A bad configuration or option. Fix the code. |
| `NotInitializedError` (`NOT_INITIALIZED`) | | A call other than `sdk.api` before `init()` resolved. Await `init()`. |
| `HubVersionError` (`HUB_VERSION`) | `expected`, `got` | The hub speaks other protocol versions than this build. Use a matching SDK or hub; `verifyHub: false` turns the check off at your risk. |
| `TrustAnchorError` (`TRUST_ANCHOR`) | `reason`: `missing`, `malformed`, `empty`, `hub_not_allowed` | The trusted list is absent, unreadable or empty, or the hub's own list was asked for where it is refused. Supply the list; never fall back to another one. |
| `WasmError` (`WASM`) | `reason`: `load`, `integrity`, `trap`, `worker` | The `.wasm` failed to load, did not match its sha256 pin, trapped, or its worker died. `integrity` means other bytes than the build's: do not work around it. After `trap` or `worker`, the next call starts a new worker. |
| `SignerError` (`SIGNER`) | `reason`: `missing`, `bad_public_key`, `bad_signature`, `bad_request`, `not_extractable`, `destroyed`, `rejected` | A call needs a signer that is not there, or the signer's key, signature or request is wrong. `rejected` wraps a signer that threw; see `cause`. |
| `ExplorerApiError` (`EXPLORER_API`) | `apiCode`, `status`, `retryAfter`, `detail`, `notFound`, `busy` | The explorer API answered `{error, code}`. `busy` (5030) is retryable; the SDK already waited and retried. |
| `HubApiError` (`HUB_API`) | `status`, `hubCode`, `detail`, `batchErrors`, `retryAfterMs` | A protocol route refused the request. `retryable` for `Busy`, `InsufficientCustody` and `Unavailable`. |
| `HubHttpError` (`HUB_HTTP`) | `status`, `body`, `retryAfterMs` | An answer that is not the API's, such as a proxy's 502. |
| `HubNetworkError` (`HUB_NETWORK`) | `timedOut`, `route` | No answer: the hub is down, the connection failed, or a browser blocked it by CORS (it cannot tell them apart). |
| `HubResponseTooLargeError` (`HUB_RESPONSE_TOO_LARGE`) | `limit` | An answer over its size cap. |
| `HubDecodeError` (`HUB_DECODE`) | `route` | An answer that does not parse as the API says, or a u64 sent as a JSON number. |
| `VerificationError` (`VERIFICATION`) | `reason`, `detail` | Hub data failed a check against the organizer's signature or the list (`params_mismatch`, `policy_mismatch`, `certificate`, ...). Treat the data as wrong. |
| `InvalidInputError` (`INVALID_INPUT`) | `reason` | An argument that breaks an integer bound, a hex form, the params or the organizer's role (`integer`, `hex`, `not_organizer`, `before_start`, `prepared_mismatch`, `committee`, ...). Nothing was sent. |
| `BallotRuleError` | `reason` | A vote that breaks the ballot rules (`vote_range`, `vote_count`, ...). A subclass of `InvalidInputError`. |
| `ReceiptError` | | A receipt that is not exactly `{electionId, pkgDigest, paramsHex}` in lowercase hex, or whose params do not decode or name another election. A subclass of `InvalidInputError`. |
| `ElectionNotReadyError` (`ELECTION_NOT_READY`) | `what`: `key_set`, `policy` | The election has no key set or policy yet. Wait, then retry. |
| `ElectionFailedError` (`ELECTION_FAILED`) | `failure` | The election failed. It will not become ready or finish. |
| `BallotError` (`BALLOT`) | `reason`, `min`, `rejectedBy` | The hub refused a ballot (`NotInCensus`, `BadVoterSignature`, `InvalidProof`, `CastAtBehind`, ...) or it cannot be recast within bounds (`cast_at_bound`). Retryable only for `QuarantineFull`. |
| `BallotSubmissionError` (`BALLOT_SUBMISSION`) | `receipt`, `castAt`, `recast`, `outcome`, `cause` | A signed ballot exists and its delivery failed. See [Voting](voting.md#recovery-with-onbuilt). |
| `ElectionSubmissionError` (`ELECTION_SUBMISSION`) | `electionId`, `paramsHex`, `outcome`, `cause` | A signed election exists and its delivery failed. See [Organizer](organizer.md#after-a-lost-answer). |
| `WaitTimeoutError` (`WAIT_TIMEOUT`) | `what`, `waitedMs` | A `waitFor...` call gave up. The thing may still happen; ask again. |
| `VerificationLimitError` (`VERIFICATION_LIMIT`) | `plan` | An election too large for the in-browser check. Run `plan.cliCommand`. |

Checks run on the WASM runtime and fail with `WasmError` when the module cannot load or traps.

## What retries on its own

The SDK retries GETs that answer `Busy` or `Unavailable` after their `Retry-After`, with at most 8 tries and 60 seconds of waits in all. Sends of ballots and elections retry under `retry` (16 attempts, 250 ms doubling, 60 seconds of waits). A `retryable` error that reaches you is one the SDK stopped retrying: waiting longer yourself is your call.

A hub that refuses a request is not retried when the answer is final: a malformed request, a bad signature, an unknown election.

## Hub codes

`HubApiError.hubCode` is one of the protocol's error names (`BadRequest`, `BodyTooLarge`, `BatchTooLarge`, `EmptyBatch`, `NotFound`, `InvalidParams`, `BadSignature`, `ElectionExists`, `CensusMismatch`, `CommitteeNotConnected`, `InvalidState`, `NotOpen`, `BatchRejected`, `Busy`, `InsufficientCustody`, `Conflict`, `ConflictingTallyInput`, `Unauthorized`, `Internal`, `Unavailable`, `ProtocolVersion`, `BodiesMissing`, `ProverBudget`). A refused ballot's reason is `BallotError.reason` (`NotInCensus`, `InvalidProof`, `ReusedNonce`, `VoterCapReached`, `CastAtOutOfWindow`, `VoterQueueFull`, ...); one refused after it was queued (`ElectionClosed`, `CustodyRefused`, `QuarantineFull`) shows as the `refused` status instead. `408` and the gateway errors `502`-`504` and `520`-`524` of a proxy are `HubHttpError`s with `retryable` set: a resend of the same ballot is safe, the hub answers it as already queued or logged. `Unauthorized` on a creation means the hub's organizer allowlist does not list your key. `ProverBudget` on a creation means the ballot policy needs more memory to prove than a voter's browser has (1 GiB estimated): fewer fields, a narrower value range or a smaller committee fit. A voter asked to prove such an election gets `VerificationError` `prover_budget`.

The explorer API's own codes are on `ExplorerApiError.apiCode`: 4000 bad parameter, 4001 unknown parameter, 4002 malformed hex, 4040 election not found, 4041 batch not found, 4043 page not found, 4044 route not found, 4050 method not allowed, 5000 internal, 5030 busy.
