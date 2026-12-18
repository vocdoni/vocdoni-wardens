# Descriptions, ballots and verification codes

An election may carry a description: a title, a description and up to 8 questions with their
options, stored on the hub and bound to the election id (SPEC.md "Election metadata"). The SDK
builds it, checks it and maps answers to ballot fields; the hub only stores it.

## Creating a described election

`createElection` with `metadata` builds the document with a fresh salt, sets the organizer nonce
to its hash, lays out a stock ballot from it, checks it against the params before anything is
sent, and uploads it after the create. A failed upload leaves the election without a name, never
with a wrong one, and is reported, not thrown.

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
    description: 'Pick the chair.',
    questions: [
      {
        title: 'Chair',
        description: '',
        type: 'single',
        options: [
          { title: 'Ana', description: '' },
          { title: 'Ben', description: '' },
        ],
        blank: true,
      },
    ],
    access: 'links',
  },
});
if (!created.metadataUploaded) console.warn('the election has no description');
```

`access` is `links`, `email` or `open`; `open` needs a CSP eligibility and the `gate` URL that
issues its credentials.

## Reading one

`sdk.api.elections.metadata(id)` fetches the stored bytes and checks them in WASM: their hash
is the nonce of the params the hub serves, the election id derives from that nonce, and the
document fits the params. A mismatch throws `VerificationError` `metadata_mismatch`; show no
label then. Lists carry `title`, the hub's unchecked reading.

A bare `ExplorerApi` carries no WASM, so its `elections.metadata` needs the `openMetadata` option
(else `ConfigError`); `elections.metadataBytes(id)` returns the stored bytes unchecked, to pass to
`openMetadata(bytes, detail.paramsHex, id)` before anything of them is shown.

```typescript
import { decodeTally, encodeAnswers } from '@vocdoni/wardens-sdk';

const doc = await sdk.api.elections.metadata(electionId);
if (doc) {
  // One list of option indices per question; the blank option is index options.length.
  const votes = await encodeAnswers(doc, [[0]]);
  await sdk.castBallot({ electionId, votes });
  const detail = await sdk.api.elections.get(electionId);
  const result = await sdk.api.elections.result(electionId);
  if (result.tally) {
    const read = await decodeTally(doc, detail.paramsHex, result.tally, result.countedCount ?? 0);
    console.log(read.map(q => (q.consistent ? q.options.map(o => o.share) : 'raw numbers only')));
  }
}
```

`decodeTally` checks each question's sums: a question that fails is `consistent: false`, and its
shares are `null`. A passing check proves nothing in a stock election: no proof covers the
ballot values, so a modified client can change the totals and keep the sums.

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
