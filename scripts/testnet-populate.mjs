// Fills a live hub with titled demo elections for manual testing of the explorer and the voting
// app. Every election is verified: each ballot is proven through the TypeScript SDK. The set has
// one finished election per ballot layout (single with blank, multiple, ranked, yesno) with a
// voter list and one per layout with credentials from the gate (open access), with revotes and
// several batches; the script closes each one, waits for the result, verifies it with every
// ballot proof checked and reads it per layout against the ballots it cast. Two more elections
// stay open for a week (a voter list and the gate) with voters who have not voted yet.
// Per election <out dir> gets the receipts as verification codes and, for open elections, the
// links of the voters who have not voted yet (their seeds when no <vote url> is given).
//
//   node scripts/testnet-populate.mjs <hub url> <trusted list file> <out dir> \
//     [<gate url> [<gate public url> [<vote url>]]]
//
// Without a gate the credential elections are skipped. The gate public url is the one written
// into the descriptions (default: the gate url). Needs the built SDK: scripts/sdk-wasm-build.sh,
// then `pnpm --filter @vocdoni/wardens-sdk build`.
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { privateDir, writePrivate } from './lib/private-files.mjs';

const [hubUrl, trustedFile, outDir, gateUrl, gatePublicArg, voteUrlArg] = process.argv.slice(2);
if (!hubUrl || !trustedFile || !outDir) {
  console.error('usage: node scripts/testnet-populate.mjs <hub url> <trusted list file> <out dir> [<gate url> [<gate public url> [<vote url>]]]');
  process.exit(2);
}
const S = await import(new URL('../packages/wardens-sdk-js/dist/index.node.mjs', import.meta.url).href);
const trusted = await readFile(trustedFile, 'utf8');
await privateDir(outDir);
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
const hex = bytes => Buffer.from(bytes).toString('hex');
const gatePublic = (gatePublicArg ?? gateUrl)?.replace(/\/$/, '');
const voteBase = voteUrlArg?.replace(/\/$/, '');

const opts = list => list.map(([title, description = '']) => ({ title, description }));
const shuffle = a => {
  const out = [...a];
  for (let i = out.length - 1; i > 0; i--) {
    const j = rnd(i);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
};
const choicesOf = layout => (layout.type === 'yesno' ? layout.statements : layout.options);

/** A random valid answer for `layout` (SPEC.md 4.5): the blank option is index `options.length`. */
const randomAnswer = layout => {
  const n = choicesOf(layout).length;
  switch (layout.type) {
    case 'single':
      return layout.blank && rnd(7) === 0 ? [n] : [rnd(n - 1)];
    case 'multiple':
      return shuffle([...Array(n).keys()]).slice(0, layout.min + rnd(layout.max - layout.min));
    case 'ranked':
      return shuffle([...Array(n).keys()]);
    default:
      return shuffle([...Array(n).keys()]).slice(0, rnd(n));
  }
};

/** The fields `answers` add up to: votes per option (blank last), Borda points, or approvals. */
const expectedFields = (layout, answers) => {
  const n = choicesOf(layout).length;
  const fields = Array(n + (layout.type === 'single' && layout.blank ? 1 : 0)).fill(0n);
  for (const answer of answers) {
    answer.forEach((choice, place) => (fields[choice] += layout.type === 'ranked' ? BigInt(n - 1 - place) : 1n));
  }
  return fields;
};

/** Casts one ballot and waits until it is logged and certified (the hub queues it first). */
const castLogged = async (v, ballot) => {
  const c = await v.sdk.castBallot({ electionId: v.electionId, ...ballot });
  const s = await v.sdk.waitForBallotStatus(v.electionId, c.pkgDigest, { timeoutMs: 300_000 });
  if (s.status !== 'logged' || !s.certified) throw new Error(`a ballot ended ${s.status}`);
  return c;
};

/** Casts ballots in parallel groups, so the hub logs them over several batches. */
const castAll = async (voters, ballots, groups) => {
  const out = [];
  const size = Math.ceil(voters.length / groups);
  for (let g = 0; g < voters.length; g += size) {
    const part = await Promise.all(voters.slice(g, g + size).map((v, i) => castLogged(v, ballots[g + i])));
    out.push(...part);
  }
  return out;
};

// `csp`: credentials from the gate, open access. `open`: left open for a week, `voted` of `voters` voted.
const scenarios = [
  {
    name: 'single with blank, voter list, 5 wardens, theta 3, revotes', nu: 5, theta: 3, voters: 10, revotes: 2, groups: 3,
    title: 'Board chair 2027',
    description: 'Elect the chair of the sports club board for the next two years. One candidate, or a blank vote.',
    layout: {
      type: 'single',
      options: opts([['Ana Ruiz', 'Coach of the youth team.'], ['Ben Carter', 'Treasurer for six years.'], ['Chloe Dubois', 'Organiser of the summer camp.']]),
      blank: true,
    },
  },
  {
    name: 'single with blank, gate credentials, revote', nu: 5, theta: 3, voters: 8, revotes: 1, csp: true,
    title: 'Name the new tram line',
    description: 'The new tram line needs a name. Anyone with the link can take part.',
    layout: {
      type: 'single',
      options: opts([['Harbour Line', 'After the old harbour.'], ['Green Line', 'Runs through the parks.'], ['Mill Line', 'Past the old mill.'], ['Hilltop Line', 'Climbs to the lookout.']]),
      blank: true,
    },
  },
  {
    name: 'multiple, voter list, many batches, revotes', nu: 5, theta: 4, voters: 12, revotes: 2, groups: 6,
    title: 'Neighbourhood budget 2027',
    description: 'Decide how the neighbourhood spends its 2027 budget: pick one to three projects. You can change your vote until the end.',
    layout: {
      type: 'multiple',
      options: opts([
        ['Playground renovation', 'New swings and a soft floor.'],
        ['Street lighting', 'Brighter lamps on the back alleys.'],
        ['Community garden', 'Raised beds and a tool shed.'],
        ['Bike parking', 'Covered racks near the station.'],
        ['Benches', 'Twenty new benches along the canal.'],
      ]),
      min: 1,
      max: 3,
    },
  },
  {
    name: 'multiple, may pick none, gate credentials', nu: 5, theta: 3, voters: 8, csp: true,
    title: 'Library extra services',
    description: 'The library may stay open longer. Which services should stay available until closing? Pick any, or none.',
    layout: {
      type: 'multiple',
      options: opts([['Study rooms', 'Bookable quiet rooms.'], ['Children corner', 'Books and games.'], ['Printing', 'Self-service printers.'], ['Cafe', 'Hot drinks and snacks.']]),
      min: 0,
      max: 4,
    },
  },
  {
    name: 'ranked, voter list, every warden needed (theta = nu)', nu: 5, theta: 5, voters: 6,
    title: 'Rank the summer festival themes',
    description: 'Order the ideas from the one you like most to the one you like least. The result is points per theme (a Borda count).',
    layout: {
      type: 'ranked',
      options: opts([['Retro arcade', 'Games and neon lights.'], ['Under the sea', 'Costumes and lanterns.'], ['Around the world', 'Food and music from many countries.'], ['Fairy tales', 'Stories told on stage.']]),
    },
  },
  {
    name: 'ranked, gate credentials, revote', nu: 3, theta: 2, voters: 6, revotes: 1, csp: true,
    title: 'Preferred meeting day',
    description: 'Put the days in order, the best first.',
    layout: { type: 'ranked', options: opts([['Monday'], ['Wednesday'], ['Saturday']]) },
  },
  {
    name: 'yesno, voter list, statements in groups of three, revote', nu: 5, theta: 3, voters: 10, revotes: 1, groups: 2,
    title: 'Assembly motions 2027',
    description: 'Approve any of the motions of the annual assembly.',
    groupSize: 3,
    layout: {
      type: 'yesno',
      statements: opts([
        ['Approve the 2026 accounts'],
        ['Raise the yearly fee', 'From 20 to 25 euros.'],
        ['Renew the board'],
        ['Move the assembly to spring'],
        ['Open a second garden'],
        ['Publish the minutes online'],
      ]),
    },
  },
  {
    name: 'yesno, gate credentials', nu: 5, theta: 3, voters: 8, csp: true,
    title: 'Approve the new park rules',
    description: 'The council proposes updated rules for the city park. Approve the ones you support.',
    layout: {
      type: 'yesno',
      statements: opts([['Dogs on a leash', 'At all times.'], ['Quiet hours', 'No amplified music after 9 pm.'], ['Picnic tables', 'Twelve more on the main lawn.'], ['Night closing', 'Gates close at midnight.']]),
    },
  },
  {
    name: 'open, voter list, 7 days, half voted', nu: 5, theta: 3, voters: 12, voted: 6, open: true,
    title: 'Community centre classes',
    description: 'Help us plan next season at the community centre: pick up to three classes. Voting stays open for a week.',
    layout: {
      type: 'multiple',
      options: opts([['Yoga', 'Tuesday evenings.'], ['Pottery', 'Saturday mornings.'], ['Coding for kids', 'Wednesday afternoons.'], ['Choir', 'Thursday evenings.'], ['Language cafe', 'Friday lunch.']]),
      min: 1,
      max: 3,
    },
  },
  {
    name: 'open, gate credentials, 7 days, a few ballots', nu: 5, theta: 3, voters: 8, voted: 3, open: true, csp: true,
    title: 'Community garden opening hours',
    description: 'An informal poll for everyone who uses the garden.',
    layout: { type: 'single', options: opts([['Mornings'], ['Evenings'], ['Weekends only']]), blank: true },
  },
];

const gate = gateUrl ? new S.GateClient({ url: gateUrl }) : undefined;

/** One scenario end to end; returns its summary entry. A failure after the create carries the election's id. */
const runScenario = async (sc, gateConfig, connected) => {
  const created = {};
  try {
    return await playScenario(sc, gateConfig, connected, created);
  } catch (err) {
    throw Object.assign(err instanceof Error ? err : new Error(String(err)), { electionId: created.electionId ?? null });
  }
};

const playScenario = async (sc, gateConfig, connected, created) => {
  const say = msg => log(`${sc.title}: ${msg}`);
  const organizerKey = await key();
  const organizer = await sdkFor({ signer: organizerKey });
  const voterKeys = await Promise.all(Array.from({ length: sc.voters }, key));
  const eligibility = sc.csp
    ? { type: 'csp', cspPublicKey: gateConfig.cspPublicKey, maxVoters: sc.open ? 500 : sc.voters }
    : { type: 'census', voters: await Promise.all(voterKeys.map(async k => ({ publicKey: await k.getPublicKey() }))) };
  // A small test network has fewer wardens than the scenario asks for.
  const nu = Math.min(sc.nu, connected);
  const theta = sc.theta === sc.nu ? nu : Math.min(sc.theta, nu);
  if (nu !== sc.nu) say(`only ${connected} wardens connected: committee ${nu}, threshold ${theta}`);
  // No ballot option: the mode is the layout's and the weight bound 1; the policy goes with the request.
  const { electionId, metadataUploaded } = await organizer.createElection({
    nu,
    theta,
    quorumQ: theta,
    end: new Date(Date.now() + (sc.open ? 7 * DAY : DAY)),
    eligibility,
    metadata: {
      title: sc.title,
      description: sc.description,
      layout: sc.layout,
      ...(sc.groupSize ? { groupSize: sc.groupSize } : {}),
      access: sc.csp ? 'open' : 'links',
      ...(sc.csp ? { gate: gatePublic } : {}),
    },
  });
  created.electionId = electionId;
  if (!metadataUploaded) throw new Error(`${sc.title}: the description was not uploaded`);
  await organizer.waitForReady(electionId, { timeoutMs: 300_000 });
  const doc = await organizer.api.elections.metadata(electionId);
  if (doc?.layout.kind !== sc.layout.type) throw new Error(`${sc.title}: the description does not open as ${sc.layout.type}`);
  say(`created and ready: ${electionId}`);

  const voting = voterKeys.slice(0, sc.open ? sc.voted : sc.voters);
  const voters = await Promise.all(voting.map(async signer => ({ sdk: await sdkFor({ signer }), electionId })));
  // A credential per ballot: a revote asks the gate again.
  const credentialFor = async v =>
    gate.requestCredential({
      electionId,
      voterId: await v.sdk.voter.getVoterId(),
      solution: await S.solveChallenge(await gate.challenge()),
    });
  const finalAnswers = [];
  const ballotFor = async (v, i) => {
    const answer = randomAnswer(sc.layout);
    finalAnswers[i] = answer;
    return {
      votes: await S.encodeAnswers(doc, answer, { runtime }),
      ...(sc.csp ? { credential: await credentialFor(v) } : {}),
    };
  };
  const ballots = await Promise.all(voters.map(ballotFor));
  const casts = await castAll(voters, ballots, sc.groups ?? 2);
  for (let i = 0; i < (sc.revotes ?? 0); i++) {
    casts.push(await castLogged(voters[i], await ballotFor(voters[i], i)));
  }
  say(`${casts.length} proven ballots logged (${sc.revotes ?? 0} revotes)`);
  const codes = await Promise.all(casts.map(c => S.encodeReceiptCode(c.receipt, { runtime })));
  await writePrivate(join(outDir, `${electionId}.codes.txt`), codes.join('\n') + '\n');

  const entry = { title: sc.title, name: sc.name, layout: sc.layout.type, eligibility: eligibility.type, electionId, ballots: casts.length, state: sc.open ? 'open' : 'finished' };
  if (sc.open) {
    // Voters who have not voted yet, so the election can still be voted in later.
    const pending = voterKeys.slice(sc.voted);
    if (sc.csp) {
      if (voteBase) await writePrivate(join(outDir, `${electionId}.links.txt`), `${voteBase}/vote/${electionId}\n`);
    } else {
      const seeds = await Promise.all(pending.map(async k => hex(await k.exportSeed())));
      if (voteBase) {
        await writePrivate(join(outDir, `${electionId}.links.txt`), seeds.map(sd => `${voteBase}/vote/${electionId}#${sd}`).join('\n') + '\n');
      } else {
        await writePrivate(join(outDir, `${electionId}.pending-voters.json`), JSON.stringify(seeds.map(seedHex => ({ seedHex })), null, 2));
      }
    }
    await writePrivate(join(outDir, `${electionId}.organizer-seed.hex`), hex(await organizerKey.exportSeed()));
    return entry;
  }

  await organizer.closeElection(electionId);
  const result = await organizer.waitForResult(electionId, { verify: { checkBallotProofs: true }, timeoutMs: 900_000 });
  if (result.state !== 'finished' || result.trust !== 'verified' || !result.report?.ballotProofsChecked)
    throw new Error(`${sc.title}: result ${result.state} ${result.trust} ${result.report?.verdict} ${result.report?.error ?? ''}`);
  // An auditor with no key of its own checks every ballot proof again.
  const report = await (await sdkFor({})).verifyElection(electionId, { checkBallotProofs: true });
  // Checking proofs of the counted set only is how a proof-checked audit works; any other warning fails.
  const unexpected = report.warnings.filter(w => w !== S.PROOFS_COUNTED_ONLY);
  if (report.verdict !== 'verified' || !report.ballotProofsChecked || unexpected.length > 0)
    throw new Error(`${sc.title}: verification ${report.verdict} ${report.error ?? ''} ${unexpected.join('; ')}`);
  const view = await organizer.api.elections.result(electionId);
  const read = await S.decodeTally(doc, view.tally ?? [], view.countedCount ?? 0, { runtime });
  const want = expectedFields(sc.layout, finalAnswers);
  if (!read.consistent || read.kind !== sc.layout.type || read.options.map(o => String(o.value)).join() !== want.map(String).join())
    throw new Error(`${sc.title}: read ${read.options.map(o => o.value)} (consistent ${read.consistent}), cast ${want}`);
  const names = choicesOf(sc.layout).map(c => c.title);
  if (read.blank) names.push('(blank)');
  // "Did not approve" counts blank and no alike: it is never a "No" count.
  entry.results = read.options.map((o, i) => ({
    [names[i]]: String(o.value),
    ...(o.notApproved !== null ? { didNotApprove: String(o.notApproved) } : {}),
  }));
  entry.counted = view.countedCount;
  say(`finished; verified with every ballot proof; ${view.countedCount} counted; read as ${sc.layout.type}: ${read.options.map((o, i) => `${names[i]}=${o.value}`).join(', ')}`);
  return entry;
};

const summary = [];
const failures = [];
try {
  const gateConfig = await gate?.config();
  const connected = (await (await sdkFor({})).api.wardens.list({ limit: 100 })).wardens.filter(w => w.connected).length;
  const run = scenarios.filter(sc => {
    if (sc.csp && !gate) log(`== skipped (no gate url): ${sc.title}`);
    return !sc.csp || gate;
  });
  // Three at a time: each voter's SDK proves in its own worker. A failure lets the others of its
  // group finish, stops the run and is listed in the summary with its election, to close by hand.
  for (let i = 0; i < run.length; i += 3) {
    const done = await Promise.allSettled(run.slice(i, i + 3).map(sc => runScenario(sc, gateConfig, connected)));
    for (const d of done) {
      if (d.status === 'fulfilled') summary.push(d.value);
      else failures.push(d.reason);
    }
    if (failures.length) break;
  }
  const failed = failures.map(f => ({ error: String(f), electionId: f?.electionId ?? null }));
  await writePrivate(join(outDir, 'summary.json'), JSON.stringify({ hubUrl, elections: summary, failed }, null, 2));
  console.log(JSON.stringify(summary, null, 2));
  if (failures.length) throw failures[0];
} catch (err) {
  console.error('populate FAILED:', err);
  process.exitCode = 1;
} finally {
  for (const sdk of owned) await sdk.destroy();
  await runtime.destroy();
}
