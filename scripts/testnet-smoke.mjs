// Runs one census election end to end on a live stock hub through the TypeScript SDK: creates it,
// casts ballots (one voter revotes), closes, waits for the verified result, re-verifies it and
// checks the explorer API. Exits non-zero on any mismatch.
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

const VOTES = [
  [1, 0, 2],
  [0, 3, 1],
  [5, 5, 5],
  [2, 0, 0],
  [0, 0, 4],
  [1, 1, 1],
];
const REVOTE = [4, 0, 3];

try {
  const organizerKey = await key();
  const voterKeys = await Promise.all(VOTES.map(() => key()));
  const census = await Promise.all(voterKeys.map(async k => ({ publicKey: await k.getPublicKey(), weight: 1 })));
  const organizer = await sdkFor({ signer: organizerKey });
  step(`creating a census election: nu=${nu} theta=${theta}, ${VOTES.length} voters`);
  const { electionId } = await organizer.createElection({
    nu,
    theta,
    quorumQ: theta,
    end: new Date(Date.now() + 3600_000),
    eligibility: { type: 'census', voters: census },
    ballot: { type: 'stock', numFields: 3, maxValue: 5 },
  });
  step('created ', electionId);
  await organizer.waitForReady(electionId, { timeoutMs: 300_000 });
  step('ready: the key ceremony finished');

  const voters = await Promise.all(voterKeys.map(signer => sdkFor({ signer })));
  // castBallot returns once the hub queued the ballot; the wait follows it until it is logged.
  const logged = async (v, c) => {
    const s = await v.waitForBallotStatus(electionId, c.pkgDigest, { timeoutMs: 300_000 });
    if (s.status !== 'logged' || !s.certified) fail(`a ballot ended ${s.status}`);
  };
  const casts = await Promise.all(voters.map((v, i) => v.castBallot({ electionId, votes: VOTES[i] })));
  await Promise.all(casts.map((c, i) => logged(voters[i], c)));
  step(`cast ${casts.length} ballots, all logged and certified`);
  const revote = await voters[0].castBallot({ electionId, votes: REVOTE });
  await logged(voters[0], revote);
  step('voter 0 voted again');

  await organizer.closeElection(electionId);
  step('closed; waiting for the tally');
  const result = await organizer.waitForResult(electionId, { verify: true, timeoutMs: 900_000 });
  const expected = [0n, 0n, 0n];
  VOTES.forEach((v, i) => (i === 0 ? REVOTE : v).forEach((x, f) => (expected[f] += BigInt(x))));
  if (result.state !== 'finished') fail(`state ${result.state}`);
  if (result.trust !== 'verified') fail(`result trust ${result.trust}`);
  if (result.tally.map(String).join() !== expected.map(String).join())
    fail(`tally ${result.tally} != ${expected}`);
  step('finished and verified; tally ', result.tally.map(String).join(', '));

  const auditor = await sdkFor({});
  const report = await auditor.verifyElection(electionId);
  if (report.verdict !== 'verified') fail(`independent check: ${report.verdict} ${report.error ?? ''}`);
  const old = await auditor.verifyElection(electionId, { receipt: casts[0].receipt });
  if (old.receipt?.finalForVoter !== false || old.receipt?.counted !== false)
    fail('the revoted ballot is not reported as superseded');
  step('independent verification: verified; the revoted ballot is superseded');

  const info = await auditor.api.info();
  const detail = await auditor.api.elections.get(electionId);
  if (detail.state !== 'finished') fail(`explorer API state ${detail.state}`);
  step(`explorer API: ${info.wardensConnected}/${info.wardens} wardens connected, election finished`);
  console.log(JSON.stringify({ hubUrl, electionId, tally: result.tally.map(String) }));
} catch (err) {
  console.error('testnet smoke FAILED:', err);
  process.exitCode = 1;
} finally {
  for (const sdk of owned) await sdk.destroy();
  await runtime.destroy();
}
