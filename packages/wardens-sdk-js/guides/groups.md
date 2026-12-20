# Election groups

A national vote runs as a group of shard elections, each an ordinary election of at most one
million voters on one hub (SPEC.md "Election groups"). A group is named by its id and the digest
of its manifest, which the organizer publishes before `start`; every link and audit pins both.
A hub URL is only a hint: the manifest counts only with the pinned digest and the organizer's
signature, both checked in WASM.

## Route a voter to its shard

```typescript
import { GroupClient } from '@vocdoni/wardens-sdk';

declare const groupId: string;
declare const manifestDigest: string;
declare const voterId: string;

const group = await GroupClient.fetch(hubUrl, groupId, manifestDigest);
// Hash rule: the shard follows from the voter id; district rule: the link names it.
const shard = await group.shardFor(voterId);
const election = shard === null ? null : group.clientFor(shard);
// `null`: the shard's reruns fork; vote nowhere and report it.
console.log(election?.electionId, election?.urls, election?.attempt);
```

`clientFor` follows the shard's rerun amendments: a failed shard is rerun alone, under the same
census, as a new election that replaces it.

## Verify a group

```typescript
import { verifyGroup } from '@vocdoni/wardens-sdk';

declare const groupId: string;
declare const manifestDigest: string;

const report = await verifyGroup(hubUrl, groupId, manifestDigest, trustedWardens);
if (report.verdict === 'complete') {
  // Every shard covered and cross-checked: the outcome's totals are the result.
} else if (report.verdict === 'incomplete') {
  // The totals are a partial sum over the covered shards: show them as such, never as the result.
}
```

The outcome's totals are per-field sums: each shard's lane tally is decoded with that shard's
policy first. Without `checkBallotProofs` the report's `warnings` say the ballot proofs were not
checked. A faulty, failed, unfinished or unreachable shard
is reported with its census size; only a manifest that does not verify or is not the pinned one
is an `error`. The native `wardens-cli verify group` runs the same check.

## Descriptions

A shard's description is version 4: `buildMetadata` writes `v: 4` when the draft has `group`
(`{ id, shard, shards, attempt }`). An app shows a shard's group label only once a manifest with
the pinned digest lists the election; until then the election "claims a group (unverified)".
