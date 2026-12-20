// Runs one yes/no census election end to end on a live hub through the TypeScript SDK: creates it
// with its description, casts proven ballots (one voter revotes), closes, waits for the verified
// result, reads it per statement, re-verifies it with every ballot proof and checks the explorer
// API. Exits non-zero on any mismatch.
//
//   node scripts/testnet-smoke.mjs <hub url> <trusted list file> [nu] [theta]
//
// Needs the built SDK: scripts/sdk-wasm-build.sh, then `pnpm --filter @vocdoni/wardens-sdk build`.
import { readFile } from 'node:fs/promises';

const [hubUrl, trustedFile, nuArg = '5', thetaArg = '3'] = process.argv.slice(2);
if (!hubUrl || !trustedFile) {
  console.error('usage: node scripts/testnet-smoke.mjs <hub url> <trusted list file> [nu] [theta]');
  process.exit(2);
}
const nu = Number(nuArg);
const theta = Number(thetaArg);
const S = await import(new URL('../packages/wardens-sdk-js/dist/index.node.mjs', import.meta.url).href);
const trusted = await readFile(trustedFile, 'utf8');
const runtime = S.createRuntime();
const owned = [];
const sdkFor = async config => {
  const sdk = new S.WardensSDK({ hubUrl, runtime, trustedWardens: trusted, ...config });
  owned.push(sdk);
  await sdk.init();
  return sdk;
};
const key = () => S.LocalSigner.generate({ runtime });
const step = (msg, extra = '') => console.log(`[${new Date().toISOString()}] ${msg}${extra}`);
const fail = msg => {
  throw new Error(msg);
};

// The statements each voter approves; a ballot may approve none of them.
const STATEMENTS = ['Approve the budget', 'Approve the statutes', 'Renew the board'];
const ANSWERS = [[0, 1], [0], [0, 2], [], [1, 2], [0, 1, 2]];
const REVOTE = [2];

try {
  const organizerKey = await key();
  const voterKeys = await Promise.all(ANSWERS.map(() => key()));
  const census = await Promise.all(voterKeys.map(async k => ({ publicKey: await k.getPublicKey(), weight: 1 })));
  const organizer = await sdkFor({ signer: organizerKey });
  step(`creating a yes/no census election: nu=${nu} theta=${theta}, ${ANSWERS.length} voters`);
  // The ballot mode is the layout's and the weight bound 1; the policy goes with the request.
  const { electionId, metadataUploaded } = await organizer.createElection({
    nu,
    theta,
    quorumQ: theta,
    end: new Date(Date.now() + 3600_000),
    eligibility: { type: 'census', voters: census },
    metadata: {
      title: 'Testnet smoke',
      description: 'Approve each statement or not.',
      layout: { type: 'yesno', statements: STATEMENTS.map(title => ({ title, description: '' })) },
      access: 'links',
    },
  });
  if (!metadataUploaded) fail('the description was not uploaded');
  step('created ', electionId);
  await organizer.waitForReady(electionId, { timeoutMs: 300_000 });
  step('ready: the key ceremony finished');
  const doc = await organizer.api.elections.metadata(electionId);
  if (doc?.layout.kind !== 'yesno') fail('the description does not open as a yes/no layout');
  const votesOf = answer => S.encodeAnswers(doc, answer, { runtime });

  const voters = await Promise.all(voterKeys.map(signer => sdkFor({ signer })));
  // castBallot returns once the hub queued the ballot; the wait follows it until it is logged.
  const logged = async (v, c) => {
    const s = await v.waitForBallotStatus(electionId, c.pkgDigest, { timeoutMs: 300_000 });
    if (s.status !== 'logged' || !s.certified) fail(`a ballot ended ${s.status}`);
  };
  const casts = await Promise.all(
    voters.map(async (v, i) => v.castBallot({ electionId, votes: await votesOf(ANSWERS[i]) }))
  );
  await Promise.all(casts.map((c, i) => logged(voters[i], c)));
  step(`cast ${casts.length} proven ballots, all logged and certified`);
  const revote = await voters[0].castBallot({ electionId, votes: await votesOf(REVOTE) });
  await logged(voters[0], revote);
  step('voter 0 voted again');

  await organizer.closeElection(electionId);
  step('closed; waiting for the tally');
  const result = await organizer.waitForResult(electionId, { verify: true, timeoutMs: 900_000 });
  const expected = STATEMENTS.map(() => 0n);
  ANSWERS.forEach((a, i) => (i === 0 ? REVOTE : a).forEach(s => (expected[s] += 1n)));
  if (result.state !== 'finished') fail(`state ${result.state}`);
  if (result.trust !== 'verified') fail(`result trust ${result.trust}`);
  if (result.fieldTally?.map(String).join() !== expected.map(String).join())
    fail(`field tally ${result.fieldTally} != ${expected}`);
  const view = await organizer.api.elections.result(electionId);
  const read = await S.decodeTally(doc, view.tally, view.countedCount, { runtime });
  const counted = BigInt(ANSWERS.length);
  if (!read.consistent || read.options.some((o, s) => o.notApproved !== counted - expected[s]))
    fail('the yes/no reading does not match the ballots');
  // "Did not approve" counts blank and no alike: it is never a "No" count.
  const lines = STATEMENTS.map((t, s) => `${t}: ${read.options[s].value} yes, ${read.options[s].notApproved} did not approve`);
  step('finished and verified; ', lines.join('; '));

  const auditor = await sdkFor({});
  const report = await auditor.verifyElection(electionId, { checkBallotProofs: true });
  if (report.verdict !== 'verified' || !report.ballotProofsChecked)
    fail(`independent check: ${report.verdict} ${report.error ?? ''}`);
  const old = await auditor.verifyElection(electionId, { receipt: casts[0].receipt });
  if (old.receipt?.finalForVoter !== false || old.receipt?.counted !== false)
    fail('the revoted ballot is not reported as superseded');
  step('independent verification with every ballot proof: verified; the revoted ballot is superseded');

  const info = await auditor.api.info();
  const detail = await auditor.api.elections.get(electionId);
  if (detail.state !== 'finished') fail(`explorer API state ${detail.state}`);
  step(`explorer API: ${info.wardensConnected}/${info.wardens} wardens connected, election finished`);
  console.log(JSON.stringify({ hubUrl, electionId, fieldTally: result.fieldTally.map(String) }));
} catch (err) {
  console.error('testnet smoke FAILED:', err);
  process.exitCode = 1;
} finally {
  for (const sdk of owned) await sdk.destroy();
  await runtime.destroy();
}
