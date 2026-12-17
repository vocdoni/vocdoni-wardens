// Fills a live stock hub with elections of different shapes through the TypeScript SDK, for
// manual testing of the explorer and the SDK: finished and open, census and CSP, different
// committees and thresholds, revotes, many batches. Every finished election is re-verified.
// Receipts and the keys of voters who have not voted yet are written to <out dir>.
//
//   node scripts/testnet-populate.mjs <hub url> <trusted list file> <out dir>
//
// Needs the built SDK: scripts/sdk-wasm-build.sh, then `pnpm --filter @vocdoni/wardens-sdk build`.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const [hubUrl, trustedFile, outDir] = process.argv.slice(2);
if (!hubUrl || !trustedFile || !outDir) {
  console.error('usage: node scripts/testnet-populate.mjs <hub url> <trusted list file> <out dir>');
  process.exit(2);
}
const S = await import(new URL('../packages/wardens-sdk-js/dist/index.node.mjs', import.meta.url).href);
const trusted = await readFile(trustedFile, 'utf8');
await mkdir(outDir, { recursive: true });
const runtime = S.createRuntime();
const owned = [];
const sdkFor = async config => {
  const sdk = new S.WardensSDK({ hubUrl, runtime, trustedWardens: trusted, ...config });
  owned.push(sdk);
  await sdk.init();
  return sdk;
};
const key = () => S.LocalSigner.generate({ runtime, extractable: true });
const log = msg => console.log(`[${new Date().toISOString()}] ${msg}`);
const DAY = 24 * 3600_000;
const rnd = n => Math.floor(Math.random() * (n + 1));
const randomVotes = (fields, max) => Array.from({ length: fields }, () => rnd(max));
const hex = bytes => Buffer.from(bytes).toString('hex');

/** Casts ballots in parallel groups, so the hub logs them over several batches. */
const castAll = async (voters, ballots, groups) => {
  const out = [];
  const size = Math.ceil(voters.length / groups);
  for (let g = 0; g < voters.length; g += size) {
    const part = await Promise.all(
      voters.slice(g, g + size).map((v, i) => v.sdk.castBallot({ electionId: v.electionId, ...ballots[g + i] }))
    );
    out.push(...part);
  }
  return out;
};

const scenarios = [
  { name: 'finished census, 5 of 5 wardens, theta 3, revotes', nu: 5, theta: 3, voters: 12, fields: 3, max: 5, revotes: 2 },
  { name: 'finished CSP, 5 wardens, theta 3, credentials', nu: 5, theta: 3, voters: 10, fields: 4, max: 3, csp: true, revotes: 1 },
  { name: 'finished census, committee of 3, theta 2', nu: 3, theta: 2, voters: 8, fields: 2, max: 9 },
  { name: 'finished census, every warden needed (theta 5)', nu: 5, theta: 5, voters: 6, fields: 5, max: 1 },
  { name: 'finished census, many batches', nu: 5, theta: 4, voters: 60, fields: 3, max: 10, groups: 12, revotes: 5 },
  { name: 'open census, 7 days, half voted', nu: 5, theta: 3, voters: 20, fields: 3, max: 5, open: true, voted: 10 },
  { name: 'open CSP, 7 days, a few ballots', nu: 5, theta: 3, voters: 8, fields: 2, max: 4, csp: true, open: true, voted: 3 },
];

const summary = [];
try {
  for (const sc of scenarios) {
    log(`== ${sc.name}`);
    const organizerKey = await key();
    const organizer = await sdkFor({ signer: organizerKey });
    const voterKeys = await Promise.all(Array.from({ length: sc.voters }, key));
    let cspKey;
    let csp;
    const eligibility = sc.csp
      ? { type: 'csp', cspPublicKey: await (cspKey = await key()).getPublicKey(), maxVoters: sc.voters }
      : {
          type: 'census',
          voters: await Promise.all(voterKeys.map(async k => ({ publicKey: await k.getPublicKey(), weight: 1 }))),
        };
    const { electionId } = await organizer.createElection({
      nu: sc.nu,
      theta: sc.theta,
      quorumQ: sc.theta,
      end: new Date(Date.now() + (sc.open ? 7 * DAY : DAY)),
      eligibility,
      ballot: { type: 'stock', numFields: sc.fields, maxValue: sc.max },
    });
    await organizer.waitForReady(electionId, { timeoutMs: 300_000 });
    log(`created and ready: ${electionId}`);
    if (sc.csp) csp = await sdkFor({ signer: cspKey });

    const voting = voterKeys.slice(0, sc.open ? sc.voted : sc.voters);
    const voters = await Promise.all(
      voting.map(async signer => ({ sdk: await sdkFor({ signer }), electionId }))
    );
    const ballots = await Promise.all(
      voters.map(async v => {
        const b = { votes: randomVotes(sc.fields, sc.max) };
        if (sc.csp) {
          const voterId = await v.sdk.voter.getVoterId();
          b.credential = await csp.csp.issueCredential({ electionId, voterId });
        }
        return b;
      })
    );
    const casts = await castAll(voters, ballots, sc.groups ?? 2);
    for (const c of casts) if (c.status !== 'logged') throw new Error(`a ballot ended ${c.status}`);
    for (let i = 0; i < (sc.revotes ?? 0); i++) {
      const again = { ...ballots[i], votes: randomVotes(sc.fields, sc.max) };
      const r = await voters[i].sdk.castBallot({ electionId, ...again });
      if (r.status !== 'logged') throw new Error(`a revote ended ${r.status}`);
      casts.push(r);
    }
    log(`${casts.length} ballots logged (${sc.revotes ?? 0} revotes)`);
    const receipts = casts.map(c => c.receipt);
    await writeFile(join(outDir, `${electionId}.receipts.json`), JSON.stringify(receipts, null, 2));

    const entry = { name: sc.name, electionId, ballots: casts.length, open: !!sc.open };
    if (sc.open) {
      // Keys of the voters who have not voted, so the election can still be voted in later.
      const pending = await Promise.all(
        voterKeys.slice(sc.voted).map(async k => ({ seedHex: hex(await k.exportSeed()) }))
      );
      await writeFile(join(outDir, `${electionId}.pending-voters.json`), JSON.stringify(pending, null, 2));
      if (sc.csp) await writeFile(join(outDir, `${electionId}.csp-seed.hex`), hex(await cspKey.exportSeed()));
      await writeFile(join(outDir, `${electionId}.organizer-seed.hex`), hex(await organizerKey.exportSeed()));
    } else {
      await organizer.closeElection(electionId);
      const result = await organizer.waitForResult(electionId, { verify: true, timeoutMs: 900_000 });
      if (result.state !== 'finished' || result.trust !== 'verified')
        throw new Error(`result ${result.state} ${result.trust}`);
      const report = await (await sdkFor({})).verifyElection(electionId);
      if (report.verdict !== 'verified') throw new Error(`verification ${report.verdict} ${report.error ?? ''}`);
      entry.tally = result.tally.map(String);
      log(`finished and verified, tally ${entry.tally.join(', ')}`);
    }
    summary.push(entry);
  }
  await writeFile(join(outDir, 'summary.json'), JSON.stringify({ hubUrl, elections: summary }, null, 2));
  console.log(JSON.stringify(summary, null, 2));
} catch (err) {
  console.error('populate FAILED:', err);
  process.exitCode = 1;
} finally {
  for (const sdk of owned) await sdk.destroy();
  await runtime.destroy();
}
