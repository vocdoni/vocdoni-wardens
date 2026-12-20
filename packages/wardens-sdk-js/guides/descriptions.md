# Descriptions, ballots and verification codes

An election may carry a description: a title and description, which are the question, and one
of four ballot layouts, stored on the hub and bound to the election id (SPEC.md "Election
metadata"). The SDK builds it, checks it against the election's ballot policy and maps answers to
ballot fields; the hub only stores it.

| `layout` | Ballot | Result |
|---|---|---|
| `{ type: 'single', options, blank? }` | One of 2 to 12 options, or the blank option (the last field) | Votes per option; share of all ballots |
| `{ type: 'multiple', options, min, max }` | `min` to `max` distinct options (`min: 0`: may pick none; no blank field) | Votes per option; share of the counted ballots |
| `{ type: 'ranked', options }` | Every option ordered, best first | Borda points: `n − 1` for a first place down to 0, no share. Not an instant-runoff or Condorcet winner. |
| `{ type: 'yesno', statements }` | Any of 2 to 64 statements approved | Yes per statement and `notApproved` = counted − yes. A ballot cannot tell "no" from blank, so never label it "No". |

Each layout is exactly one ballot mode (`modeOfLayout`); a reader refuses a description whose
layout is not the mode of the election's policy, field for field. `groupSize` (1 to 64) is a
display hint that no check reads.

## Creating a described election

`createElection` with `metadata` builds the document with a fresh salt, sets the organizer nonce
to its hash, takes the layout's mode as the ballot mode (with `maxWeight` 1 unless `ballot`
says otherwise), checks the document against the params and policy before anything is sent, and
uploads it after the create. A failed upload leaves the election without a name, never with a
wrong one, and is reported, not thrown.

```typescript
import { WardensSDK } from '@vocdoni/wardens-sdk';

const sdk = new WardensSDK({ hubUrl, trustedWardens, signer });
await sdk.init();
const created = await sdk.createElection({
  nu: 3,
  theta: 2,
  quorumQ: 2,
  end: Math.floor(Date.now() / 1000) + 3600,
  eligibility: { type: 'census', voters: [{ publicKey: new Uint8Array(1952) }] },
  metadata: {
    title: 'Board 2027',
    description: 'Who chairs the board?',
    layout: {
      type: 'single',
      options: [
        { title: 'Ana', description: '' },
        { title: 'Ben', description: '' },
      ],
      blank: true,
    },
    access: 'links',
  },
});
if (!created.metadataUploaded) console.warn('the election has no description');
```

`access` is `links`, `email` or `open`; `open` needs a CSP eligibility and the `gate` URL that
issues its credentials.

## Reading one

`sdk.api.elections.metadata(id)` fetches the stored bytes and the hub's ballot policy and checks
them in WASM: the policy binds the params the hub serves, the bytes' hash is their nonce, the
election id derives from that nonce, and the layout is the policy's mode. A mismatch (a missing
policy included) throws `VerificationError` `metadata_mismatch`; show no label then. Lists carry
`title`, the hub's unchecked reading.

A bare `ExplorerApi` carries no WASM, so its `elections.metadata` needs the `openMetadata` option
(else `ConfigError`); `elections.metadataBytes(id)` returns the stored bytes unchecked, to pass to
`openMetadata(bytes, detail.paramsHex, policy, id)` with the bytes of
`GET /v1/elections/{id}/policy` before anything of them is shown.

```typescript
import { decodeTally, encodeAnswers } from '@vocdoni/wardens-sdk';

const doc = await sdk.api.elections.metadata(electionId);
if (doc) {
  // The chosen option indices, best first for `ranked`; the blank option is index options.length.
  const votes = await encodeAnswers(doc, [0]);
  await sdk.castBallot({ electionId, votes });
  const result = await sdk.api.elections.result(electionId);
  if (result.tally) {
    const read = await decodeTally(doc, result.tally, result.countedCount ?? 0);
    console.log(read.kind, read.consistent ? read.options.map(o => o.share) : 'raw numbers');
  }
}
```

`decodeTally` reads the published lane tally per field with the policy the document was opened
under, and checks the sums: every value at most the counted ballots (times `n − 1` for `ranked`)
and their sum what the layout implies. Every ballot was proven, so a failing check means a fault,
not a modified client; it is `consistent: false` and its shares are `null`.

The document's params and policy are the hub's word. To show a tally as checked, read the
report's own tally and count, and pass `{ paramsDigest: report.paramsDigest }`: a document opened
against other params is refused with `VerificationError` `params_mismatch`, since other params
can read the same lanes as other numbers.

## Verification codes

A receipt fits in 130 characters. `verifyElection` and `checkReceipt` accept the code in place
of a receipt: the SDK fetches the election's params and checks their digest first, and a code of
other params ends `incomplete` with `errorCode: 'receipt_params_mismatch'`.

```typescript
import { encodeReceiptCode, isReceiptCode } from '@vocdoni/wardens-sdk';

const code = await encodeReceiptCode(receipt);
if (isReceiptCode(code)) {
  const report = await sdk.checkReceipt(code);
  console.log(report.verdict);
}
```

## The gate

A `wardens-gate` mails invitations and issues CSP credentials behind a proof-of-work challenge.
`GateClient` talks to it; `solveChallenge` solves its challenge with WebCrypto.

```typescript
import { GateClient, solveChallenge } from '@vocdoni/wardens-sdk';

const gate = new GateClient({ url: 'https://gate.example' });
const credential = await gate.requestCredential({
  electionId,
  voterId: await sdk.voter.getVoterId(),
  solution: await solveChallenge(await gate.challenge()),
});
const invitations = [{ email: 'ana@example.org', seed: new Uint8Array(32) }];
const results = await gate.sendInvitations({
  electionId,
  solution: await solveChallenge(await gate.challenge()),
  invitations,
  signature: await sdk.organizer.signGateInvitations(electionId, invitations),
});
console.log(credential.length, results.map(r => r.status));
```
