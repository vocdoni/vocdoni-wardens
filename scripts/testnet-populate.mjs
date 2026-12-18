// Fills a live stock hub with titled elections for manual testing of the explorer and the
// voting app: finished and open, links and open (CSP gate) access, different committees and
// thresholds, revotes, many batches, single/multiple/ranked questions. Every finished election
// is re-verified and read back per question.
// Per election <out dir> gets the receipts as verification codes and, for open elections, the
// links of the voters who have not voted yet (their seeds when no <vote url> is given).
//
//   node scripts/testnet-populate.mjs <hub url> <trusted list file> <out dir> \
//     [<gate url> [<gate public url> [<vote url>]]]
//
// Without a gate the CSP scenarios are skipped. The gate public url is the one written into the
// descriptions (default: the gate url). Needs the built SDK: scripts/sdk-wasm-build.sh, then
// `pnpm --filter @vocdoni/wardens-sdk build`.
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';

const [hubUrl, trustedFile, outDir, gateUrl, gatePublicArg, voteUrlArg] = process.argv.slice(2);
if (!hubUrl || !trustedFile || !outDir) {
  console.error('usage: node scripts/testnet-populate.mjs <hub url> <trusted list file> <out dir> [<gate url> [<gate public url> [<vote url>]]]');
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
const hex = bytes => Buffer.from(bytes).toString('hex');
const gatePublic = (gatePublicArg ?? gateUrl)?.replace(/\/$/, '');
const voteBase = voteUrlArg?.replace(/\/$/, '');

/** A question; `opts` are [title, description] pairs. */
const q = (type, title, description, opts, extra = {}) => ({
  type,
  title,
  description,
  options: opts.map(([t, d]) => ({ title: t, description: d })),
  ...extra,
});
const shuffle = a => {
  const out = [...a];
  for (let i = out.length - 1; i > 0; i--) {
    const j = rnd(i);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
};
/** Random valid answers per question; blank is the index `options.length`. */
const randomAnswers = questions =>
  questions.map(qn => {
    const n = qn.options.length;
    if (qn.blank && rnd(9) === 0) return [n];
    if (qn.type === 'single') return [rnd(n - 1)];
    if (qn.type === 'ranked') return shuffle([...Array(n).keys()]);
    const k = qn.min + rnd(qn.max - qn.min);
    return shuffle([...Array(n).keys()]).slice(0, k);
  });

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

const scenarios = [
  {
    name: 'finished links, 5 wardens, theta 3, revotes', nu: 5, theta: 3, voters: 12, revotes: 2,
    title: 'Neighbourhood budget 2027',
    description: 'Decide how the neighbourhood spends its 2027 budget. Everyone living on the street can vote once; you can change your vote until the end.',
    questions: [
      q('multiple', 'Which projects should be funded?', 'Pick up to three.', [
        ['Playground renovation', 'New swings and a soft floor.'],
        ['Street lighting', 'Brighter lamps on the back alleys.'],
        ['Community garden', 'Raised beds and a tool shed.'],
        ['Bike parking', 'Covered racks near the station.'],
        ['Benches', 'Twenty new benches along the canal.'],
      ], { min: 1, max: 3 }),
      q('single', 'Who should manage the money?', 'One option.', [
        ['Residents committee', 'Elected volunteers.'],
        ['City district office', 'Paid staff of the district.'],
      ], { blank: true }),
    ],
  },
  {
    name: 'finished open access, 5 wardens, theta 3, credentials', nu: 5, theta: 3, voters: 10, revotes: 1, csp: true,
    title: 'Choose the new library opening hours',
    description: 'The public library can open longer on weekdays. Tell us which hours work best for you.',
    questions: [
      q('single', 'Weekday closing time', 'When should the library close?', [
        ['6 pm', 'As today.'],
        ['8 pm', 'Two hours later.'],
        ['10 pm', 'Open late.'],
      ]),
      q('single', 'Sunday opening', 'Should the library open on Sundays?', [
        ['Yes, 10 am to 2 pm', 'A short morning session.'],
        ['No', 'Keep Sundays closed.'],
      ], { blank: true }),
      q('multiple', 'Extra services', 'Which should stay available until closing?', [
        ['Study rooms', 'Bookable quiet rooms.'],
        ['Children corner', 'Books and games.'],
        ['Printing', 'Self-service printers.'],
        ['Cafe', 'Hot drinks and snacks.'],
      ], { min: 1, max: 4 }),
    ],
  },
  {
    name: 'finished links, committee of 3, theta 2', nu: 3, theta: 2, voters: 8,
    title: 'Board election',
    description: 'Elect the chair of the sports club board for the next two years.',
    questions: [
      q('single', 'Chair', 'Vote for one candidate.', [
        ['Ana Ruiz', 'Coach of the youth team.'],
        ['Ben Carter', 'Treasurer for six years.'],
        ['Chloe Dubois', 'Organiser of the summer camp.'],
      ], { blank: true }),
    ],
  },
  {
    name: 'finished links, every warden needed (theta 5)', nu: 5, theta: 5, voters: 6,
    title: 'Rank the summer festival themes',
    description: 'The festival committee needs a theme. Order the ideas from the one you like most to the one you like least.',
    questions: [
      q('ranked', 'Theme ranking', 'Best first.', [
        ['Retro arcade', 'Games and neon lights.'],
        ['Under the sea', 'Costumes and lanterns.'],
        ['Around the world', 'Food and music from many countries.'],
        ['Fairy tales', 'Stories told on stage.'],
      ]),
    ],
  },
  {
    name: 'finished links, many batches', nu: 5, theta: 4, voters: 60, groups: 12, revotes: 5,
    title: 'Approve the new park rules',
    description: 'The council proposes updated rules for the city park. Please review each rule and vote.',
    questions: [
      q('single', 'Dogs on a leash', 'Dogs must be leashed at all times.', [['Approve', ''], ['Reject', '']], { blank: true }),
      q('single', 'Quiet hours', 'No amplified music after 9 pm.', [['Approve', ''], ['Reject', '']], { blank: true }),
      q('multiple', 'Where to add picnic tables', 'Choose one or two areas.', [
        ['Lake shore', 'Near the pier.'],
        ['Main lawn', 'Open and sunny.'],
        ['Forest edge', 'In the shade.'],
      ], { min: 1, max: 2 }),
    ],
  },
  {
    name: 'open links, 7 days, half voted', nu: 5, theta: 3, voters: 20, voted: 10, open: true,
    title: 'Pick the community centre programme',
    description: 'Help us plan next season at the community centre. Voting stays open for a week.',
    questions: [
      q('multiple', 'Classes you would join', 'Choose up to four.', [
        ['Yoga', 'Tuesday evenings.'],
        ['Pottery', 'Saturday mornings.'],
        ['Coding for kids', 'Wednesday afternoons.'],
        ['Choir', 'Thursday evenings.'],
        ['Language cafe', 'Friday lunch.'],
        ['Chess club', 'Monday evenings.'],
      ], { min: 1, max: 4 }),
      q('ranked', 'Preferred weekday', 'Best first.', [
        ['Monday', ''], ['Wednesday', ''], ['Friday', ''],
      ]),
    ],
  },
  {
    name: 'open access, 7 days, a few ballots', nu: 5, theta: 3, voters: 8, voted: 3, open: true, csp: true,
    title: 'Name the new tram line',
    description: 'The new tram line needs a name. Anyone with the link can take part.',
    questions: [
      q('single', 'Name', 'Choose one.', [
        ['Harbour Line', 'After the old harbour.'],
        ['Green Line', 'Runs through the parks.'],
        ['Mill Line', 'Past the old mill.'],
        ['Hilltop Line', 'Climbs to the lookout.'],
      ], { blank: true }),
    ],
  },
];

const summary = [];
const gate = gateUrl ? new S.GateClient({ url: gateUrl }) : undefined;
try {
  const gateConfig = await gate?.config();
  const connected = (await (await sdkFor({})).api.wardens.list({ limit: 100 })).wardens.filter(w => w.connected).length;
  for (const sc of scenarios) {
    if (sc.csp && !gate) {
      log(`== skipped (no gate url): ${sc.title}`);
      continue;
    }
    log(`== ${sc.title} (${sc.name})`);
    const organizerKey = await key();
    const organizer = await sdkFor({ signer: organizerKey });
    const voterKeys = await Promise.all(Array.from({ length: sc.voters }, key));
    const eligibility = sc.csp
      ? { type: 'csp', cspPublicKey: gateConfig.cspPublicKey, maxVoters: sc.voters }
      : {
          type: 'census',
          voters: await Promise.all(voterKeys.map(async k => ({ publicKey: await k.getPublicKey(), weight: 1 }))),
        };
    const questions = sc.questions;
    // A small test network has fewer wardens than the scenario asks for.
    const nu = Math.min(sc.nu, connected);
    const theta = sc.theta === sc.nu ? nu : Math.min(sc.theta, nu);
    if (nu !== sc.nu) log(`only ${connected} wardens connected: committee ${nu}, threshold ${theta}`);
    const { electionId, metadataUploaded } = await organizer.createElection({
      nu,
      theta,
      quorumQ: theta,
      end: new Date(Date.now() + (sc.open ? 7 * DAY : DAY)),
      eligibility,
      metadata: {
        title: sc.title,
        description: sc.description,
        questions,
        access: sc.csp ? 'open' : 'links',
        ...(sc.csp ? { gate: gatePublic } : {}),
      },
    });
    if (!metadataUploaded) throw new Error('the description was not uploaded');
    await organizer.waitForReady(electionId, { timeoutMs: 300_000 });
    const doc = await organizer.api.elections.metadata(electionId);
    if (!doc) throw new Error('the hub serves no description');
    log(`created and ready: ${electionId}`);

    const voting = voterKeys.slice(0, sc.open ? sc.voted : sc.voters);
    const voters = await Promise.all(
      voting.map(async signer => ({ sdk: await sdkFor({ signer }), electionId }))
    );
    // A credential per ballot: a revote asks the gate again.
    const credentialFor = async v =>
      gate.requestCredential({
        electionId,
        voterId: await v.sdk.voter.getVoterId(),
        solution: await S.solveChallenge(await gate.challenge()),
      });
    const ballotFor = async v => ({
      votes: await S.encodeAnswers(doc, randomAnswers(questions), { runtime }),
      ...(sc.csp ? { credential: await credentialFor(v) } : {}),
    });
    const ballots = await Promise.all(voters.map(ballotFor));
    const casts = await castAll(voters, ballots, sc.groups ?? 2);
    for (let i = 0; i < (sc.revotes ?? 0); i++) {
      casts.push(await castLogged(voters[i], await ballotFor(voters[i])));
    }
    log(`${casts.length} ballots logged (${sc.revotes ?? 0} revotes)`);
    const codes = await Promise.all(casts.map(c => S.encodeReceiptCode(c.receipt, { runtime })));
    await writeFile(join(outDir, `${electionId}.codes.txt`), codes.join('\n') + '\n');

    const entry = { title: sc.title, name: sc.name, electionId, ballots: casts.length, state: sc.open ? 'open' : 'finished' };
    if (sc.open) {
      // Voters who have not voted yet, so the election can still be voted in later.
      const pending = voterKeys.slice(sc.voted);
      if (sc.csp) {
        if (voteBase) await writeFile(join(outDir, `${electionId}.links.txt`), `${voteBase}/vote/${electionId}\n`);
      } else {
        const seeds = await Promise.all(pending.map(async k => hex(await k.exportSeed())));
        if (voteBase) {
          await writeFile(join(outDir, `${electionId}.links.txt`), seeds.map(sd => `${voteBase}/vote/${electionId}#${sd}`).join('\n') + '\n');
        } else {
          await writeFile(join(outDir, `${electionId}.pending-voters.json`), JSON.stringify(seeds.map(seedHex => ({ seedHex })), null, 2));
        }
      }
      await writeFile(join(outDir, `${electionId}.organizer-seed.hex`), hex(await organizerKey.exportSeed()));
    } else {
      await organizer.closeElection(electionId);
      const result = await organizer.waitForResult(electionId, { verify: true, timeoutMs: 900_000 });
      if (result.state !== 'finished' || result.trust !== 'verified')
        throw new Error(`result ${result.state} ${result.trust}`);
      const report = await (await sdkFor({})).verifyElection(electionId);
      if (report.verdict !== 'verified') throw new Error(`verification ${report.verdict} ${report.error ?? ''}`);
      const detail = await organizer.api.elections.get(electionId);
      const view = await organizer.api.elections.result(electionId);
      const read = await S.decodeTally(doc, detail.paramsHex, view.tally ?? [], view.countedCount ?? 0, { runtime });
      entry.results = read.map((r, i) => {
        if (!r.consistent) throw new Error(`question ${i} tally is inconsistent`);
        const names = questions[i].options.map(o => o.title);
        if (r.blank) names.push('(blank)');
        return { question: questions[i].title, options: Object.fromEntries(r.options.map((o, j) => [names[j], String(o.value)])) };
      });
      log(`finished and verified, counted ${view.countedCount}`);
      for (const r of entry.results) log(`  ${r.question}: ${Object.entries(r.options).map(([k, v]) => `${k}=${v}`).join(', ')}`);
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
