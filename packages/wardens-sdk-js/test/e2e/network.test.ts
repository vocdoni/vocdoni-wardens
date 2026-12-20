/**
 * The SDK end to end on the docker test network (SDK spec §11 e2e; run by docker/e2e.sh). Skipped
 * unless WARDENS_E2E=1, which then requires every variable below. Every election is verified:
 * each ballot is proven in WASM (Node workers, and Chromium for the browser voter).
 *
 *   HUB_URL         the hub
 *   TRUSTED_DIR     holds hub.txt, the trusted list of the hub's wardens
 *   WARDENS_CLI     the native `wardens-cli`, for the parity step
 *   EXPLORER_URL    the explorer, as this container reaches it
 *   E2E_OUT         where demo.json, the receipts and hub.env are written
 *
 * The SDK under test is the built package (dist/), with its node worker and shipped `.wasm`.
 */
import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type * as Sdk from '../../src';
import { startBrowserVoter, type BrowserVoter } from './helpers/browserVoter';
import { hexToBytes } from './helpers/bytes';
import { loadCiphertextReader, leakPatterns } from './helpers/ciphertexts';
import { comparable, runCli } from './helpers/cli';
import { flipFirstTallyValue, flipOrganizerSig, startTamperProxy } from './helpers/tamper-proxy';

const E2E = process.env.WARDENS_E2E === '1';
const need = (name: string) => {
  const value = process.env[name];
  if (!value) throw new Error(`WARDENS_E2E=1 needs ${name}`);
  return value;
};

const DIST = new URL('../../dist/index.node.mjs', import.meta.url);
const OPENAPI = new URL('../../../../apps/explorer/openapi.json', import.meta.url);
const HOUR_MS = 3600_000;
const RESULT_MS = 900_000;
/** The warning of every run that checked the ballot proofs: the counted set's, no others. */
const PROOFS_COUNTED_ONLY = 'proofs checked for the counted set only';

/** Weighted census ballots: three fields of 0..5 whose sum is at most 12, times the weight. */
const MODE: Sdk.BallotMode = {
  numFields: 3,
  minValue: 0n,
  maxValue: 5n,
  uniqueValues: false,
  costExponent: 1,
  maxValueSum: 12n,
  minValueSum: 0n,
  costFromWeight: false,
  weighted: true,
};
const WEIGHTS = [1, 2, 1, 2, 1, 1, 2, 1];
const CENSUS_VOTES = [
  [5, 0, 0],
  [1, 2, 3],
  [0, 0, 5],
  [2, 2, 2],
  [3, 1, 0],
  [0, 5, 5],
  [4, 4, 4],
  [1, 0, 1],
];
const CENSUS_REVOTE = [0, 1, 5];
const BROWSER_VOTES = [2, 3, 1];
/** CSP ballots of weight 1 under the same field rules, unweighted. */
const CSP_MODE: Sdk.BallotMode = { ...MODE, weighted: false };
const CSP_VOTES = [
  [1, 0, 2],
  [0, 3, 1],
  [4, 4, 4],
  [2, 0, 0],
  [0, 0, 4],
  [1, 1, 1],
  [3, 2, 0],
  [0, 4, 2],
];
const CSP_RECAST = [4, 0, 3];

const option = (title: string) => ({ title, description: '' });

/**
 * AC8: one election per layout in census and in CSP mode, three voters each. `answers` are the
 * voters' choices; `values` the field sums they make, and for `yesno` `notApproved` is three
 * minus the yes count (never a "No" count).
 */
const LAYOUTS: {
  layout: Sdk.BallotLayout;
  answers: number[][];
  values: bigint[];
  shares: (number | null)[];
  notApproved: bigint[] | null;
}[] = [
  {
    // A, A and blank: the blank option is the last field.
    layout: { type: 'single', options: ['Ana', 'Ben', 'Cleo'].map(option), blank: true },
    answers: [[0], [0], [3]],
    values: [2n, 0n, 0n, 1n],
    shares: [2 / 3, 0, 0, 1 / 3],
    notApproved: null,
  },
  {
    layout: { type: 'multiple', options: ['A', 'B', 'C', 'D'].map(option), min: 0, max: 2 },
    answers: [[0, 1], [1], []],
    values: [1n, 2n, 0n, 0n],
    shares: [1 / 3, 2 / 3, 0, 0],
    notApproved: null,
  },
  {
    // Borda points: n − 1 for the first choice down to 0.
    layout: { type: 'ranked', options: ['X', 'Y', 'Z'].map(option) },
    answers: [
      [0, 1, 2],
      [1, 0, 2],
      [0, 2, 1],
    ],
    values: [5n, 3n, 1n],
    shares: [null, null, null],
    notApproved: null,
  },
  {
    layout: { type: 'yesno', statements: ['S1', 'S2', 'S3', 'S4'].map(option) },
    answers: [[0, 3], [3], []],
    values: [1n, 0n, 0n, 2n],
    shares: [1 / 3, 0, 0, 2 / 3],
    notApproved: [2n, 3n, 3n, 1n],
  },
];

const sumFields = (ballots: readonly { votes: readonly number[]; weight: number }[]) =>
  ballots.reduce((acc, b) => acc.map((v, i) => v + BigInt(b.votes[i] * b.weight)), [0n, 0n, 0n]);

/** Runs `tasks` with at most `limit` at once: each ballot proves in a worker of its own. */
const pool = async <T>(limit: number, tasks: (() => Promise<T>)[]) => {
  const results: T[] = new Array<T>(tasks.length);
  let next = 0;
  const run = async () => {
    while (next < tasks.length) {
      const i = next++;
      results[i] = await tasks[i]();
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, tasks.length) }, run));
  return results;
};

interface HubRun {
  name: 'census' | 'csp';
  electionId: string;
  /** Every envelope built for this election, sent or not. */
  envelopes: Uint8Array[];
  /** The receipts of the voter who voted twice: [replaced, final]. */
  revote: [Sdk.Receipt, Sdk.Receipt];
  /** Every logged ballot. */
  receipts: Sdk.Receipt[];
  /** The published tally: the policy's packed lanes. */
  tally: string[];
  /** The tally per ballot field. */
  fieldTally: string[];
}

describe.skipIf(!E2E)('the SDK on the docker test network', () => {
  let S: typeof Sdk;
  let runtime: Sdk.WardensRuntime;
  let hubUrl: string;
  let trusted: string;
  let trustedFile: string;
  let cli: string;
  let explorerUrl: string;
  let out: string;
  let browser: BrowserVoter | undefined;
  const sdks: Sdk.WardensSDK[] = [];
  const keys: Sdk.LocalSigner[] = [];
  const runs: Partial<Record<HubRun['name'], HubRun>> = {};
  /** Every election that reached `finished`, and those left `ready`. */
  const finished: string[] = [];
  const leftReady: string[] = [];
  const layoutRuns: {
    layout: Sdk.LayoutKind;
    eligibility: 'census' | 'csp';
    electionId: string;
    fieldTally: string[];
  }[] = [];
  let neverLogged: Sdk.Receipt;
  let browserReceipt: Sdk.Receipt;

  const sdkFor = async (url: string, config: Partial<Sdk.WardensSDKConfig> = {}) => {
    const sdk = new S.WardensSDK({ hubUrl: url, runtime, ...config });
    sdks.push(sdk);
    await sdk.init();
    return sdk;
  };
  const key = async () => {
    const k = await S.LocalSigner.generate({ runtime });
    keys.push(k);
    return k;
  };
  const run = (name: HubRun['name']) => {
    const r = runs[name];
    if (!r) throw new Error(`the ${name} election did not run`);
    return r;
  };
  const rawGet = async (url: string) => {
    const res = await fetch(url);
    expect(res.status, url).toBe(200);
    return new Uint8Array(await res.arrayBuffer());
  };

  beforeAll(async () => {
    hubUrl = need('HUB_URL');
    trustedFile = join(need('TRUSTED_DIR'), 'hub.txt');
    cli = need('WARDENS_CLI');
    explorerUrl = need('EXPLORER_URL');
    out = need('E2E_OUT');
    await mkdir(out, { recursive: true });
    trusted = await readFile(trustedFile, 'utf8');
    S = (await import(DIST.href)) as typeof Sdk;
    runtime = S.createRuntime();
  });

  afterAll(async () => {
    await browser?.close();
    for (const sdk of sdks) await sdk.destroy();
    for (const k of keys) await k.destroy();
    await runtime?.destroy();
  });

  it('1. a weighted census election: revote, browser voter, verified result and receipts', async () => {
    browser = await startBrowserVoter();
    const browserPk = await browser.generateKey();

    const organizerKey = await key();
    const voterKeys = await Promise.all(WEIGHTS.map(() => key()));
    const census: Sdk.CensusVoter[] = await Promise.all(
      voterKeys.map(async (k, i) => ({ publicKey: await k.getPublicKey(), weight: WEIGHTS[i] }))
    );
    census.push({ publicKey: browserPk, weight: 1 });

    const organizer = await sdkFor(hubUrl, { trustedWardens: trusted, signer: organizerKey });
    const stages: Sdk.CreateStage[] = [];
    const created = await organizer.createElection(
      {
        nu: 3,
        theta: 2,
        quorumQ: 2,
        end: new Date(Date.now() + HOUR_MS),
        eligibility: { type: 'census', voters: census },
        ballot: { mode: MODE, maxWeight: 4 },
      },
      { onProgress: s => stages.push(s) }
    );
    // The policy travels with the create request: no install, no wait for the wardens.
    expect(stages).toEqual(['signing', 'submitting']);
    const id = created.electionId;
    const ready = await organizer.waitForReady(id);
    expect(ready.paramsHex).toBe(created.paramsHex);
    // The hub serves the policy it was sent, and it binds the signed params.
    const policy = await organizer.verifier.describePolicy(id);
    expect(policy).toMatchObject({ electionId: id, mode: MODE, maxWeight: 4n });

    // Step 5: a wrong list and no list are refused before any ballot is built.
    const strangers = [1, 2, 3]
      .map(i => `${randomBytes(32).toString('hex')} stranger-${i}`)
      .join('\n');
    const wrong = await sdkFor(hubUrl, { trustedWardens: strangers, signer: voterKeys[7] });
    await expect(wrong.castBallot({ electionId: id, votes: [1, 1, 1] })).rejects.toBeInstanceOf(
      S.VerificationError
    );
    await expect(wrong.waitForReady(id, { timeoutMs: 10_000 })).rejects.toBeInstanceOf(
      S.VerificationError
    );
    const noList = await sdkFor(hubUrl, { signer: voterKeys[7] });
    await expect(noList.castBallot({ electionId: id, votes: [1, 1, 1] })).rejects.toBeInstanceOf(
      S.TrustAnchorError
    );
    // A ballot its mode refuses never reaches the prover: 6 is above the fields' 0..5.
    const voter7 = await sdkFor(hubUrl, { trustedWardens: trusted, signer: voterKeys[7] });
    await expect(voter7.castBallot({ electionId: id, votes: [6, 0, 0] })).rejects.toBeInstanceOf(
      S.BallotRuleError
    );

    // Step 4, second proxy: a flipped organizer signature stops the voter before any ballot.
    const sigProxy = await startTamperProxy(hubUrl, flipOrganizerSig(id, created.params.committee));
    try {
      const viaProxy = await sdkFor(sigProxy.url, {
        trustedWardens: trusted,
        signer: voterKeys[7],
      });
      const built: string[] = [];
      await expect(
        viaProxy.castBallot(
          { electionId: id, votes: [1, 1, 1] },
          { onBuilt: b => void built.push(b.pkgDigest) }
        )
      ).rejects.toBeInstanceOf(S.VerificationError);
      expect(built).toEqual([]);
      expect(sigProxy.errors).toEqual([]);
      expect(sigProxy.tampered).toContain(`/v1/elections/${id}`);
      expect(sigProxy.requests.filter(r => r.startsWith('POST'))).toEqual([]);
    } finally {
      await sigProxy.close();
    }
    expect((await organizer.api.elections.get(id)).ballotCount).toBe(0);

    // Eight voters sharing one runtime, each SDK with its own work worker.
    const envelopes: Uint8Array[] = [];
    const onBuilt = (b: Sdk.BuiltBallot) => void envelopes.push(b.envelope);
    const voters = await Promise.all(
      voterKeys.map(k => sdkFor(hubUrl, { trustedWardens: trusted, signer: k }))
    );
    const phases: Sdk.CastStage[] = [];
    const casts = await pool(
      4,
      voters.map(
        (v, i) => () =>
          v.castBallot(
            { electionId: id, votes: CENSUS_VOTES[i] },
            { onBuilt, onProgress: e => void (i === 0 && phases.push(e.stage)) }
          )
      )
    );
    expect(phases).toEqual([
      'key-set',
      'policy',
      'weight',
      'building',
      'proving',
      'signing',
      'submitting',
    ]);
    for (const c of casts) {
      expect(c.status).toBe('queued');
      expect(c.recast).toBe(false);
    }
    const revote = await voters[0].castBallot(
      { electionId: id, votes: CENSUS_REVOTE },
      { onBuilt }
    );
    expect(revote.status).toBe('queued');
    expect(revote.pkgDigest).not.toBe(casts[0].pkgDigest);
    // Queued, then logged under a certificate the SDK checks (SPEC.md "Ingest queue").
    for (const c of [...casts, revote]) {
      const logged = await voters[0].waitForBallotStatus(id, c.pkgDigest);
      expect(logged).toMatchObject({ certified: true });
      expect(['logged', 'superseded']).toContain(logged.status);
    }

    // A ballot built and never sent: its receipt must not be counted (ruling R30).
    const unsent = await voters[1].voter.buildBallot({ electionId: id, votes: [1, 1, 1] });
    expect(unsent.proofBytes).toBeGreaterThan(0);
    envelopes.push(unsent.envelope);
    neverLogged = unsent.receipt;

    const fromBrowser = await browser.cast({
      hubUrl,
      trustedWardens: trusted,
      electionId: id,
      votes: BROWSER_VOTES,
    });
    expect(fromBrowser.status).toBe('queued');
    expect(fromBrowser.secureContext).toBe(false);
    expect(browser.pageErrors).toEqual([]);
    envelopes.push(hexToBytes(fromBrowser.envelope));
    browserReceipt = fromBrowser.receipt;

    const first = await voters[0].voter.getBallotStatus(id, casts[0].pkgDigest);
    expect(first).toMatchObject({ status: 'superseded', certified: true, trust: 'hub' });

    await organizer.closeElection(id);
    const result = await organizer.waitForResult(id, {
      verify: { checkBallotProofs: true },
      timeoutMs: RESULT_MS,
    });
    const expected = sumFields([
      ...CENSUS_VOTES.map((votes, i) => ({
        votes: i === 0 ? CENSUS_REVOTE : votes,
        weight: WEIGHTS[i],
      })),
      { votes: BROWSER_VOTES, weight: 1 },
    ]);
    expect(result).toMatchObject({ state: 'finished', trust: 'verified', fieldTally: expected });
    expect(result.report).toMatchObject({
      verdict: 'verified',
      checkKind: 'fullWithProofs',
      ballotProofsChecked: true,
      warnings: [PROOFS_COUNTED_ONLY],
      trustSource: 'user',
      error: null,
    });
    const tally = (result.tally ?? []).map(String);
    expect(result.report?.tally).toEqual(tally);

    const counted = await voters[0].waitForBallotStatus(id, revote.pkgDigest, {
      target: 'counted',
    });
    expect(counted).toMatchObject({ status: 'counted', certified: true });

    finished.push(id);
    runs.census = {
      name: 'census',
      electionId: id,
      envelopes,
      revote: [casts[0].receipt, revote.receipt],
      receipts: [...casts.map(c => c.receipt), revote.receipt, browserReceipt],
      tally,
      fieldTally: expected.map(String),
    };
  });

  it('1. receipts: counted, superseded through the full check, not in the counted set', async () => {
    const v = run('census');
    const sdk = await sdkFor(hubUrl, { trustedWardens: trusted });
    const [firstReceipt, finalReceipt] = v.revote;

    const full = await sdk.verifyElection(v.electionId, { checkBallotProofs: true });
    expect(full).toMatchObject({
      verdict: 'verified',
      checkKind: 'fullWithProofs',
      tally: v.tally,
      warnings: [PROOFS_COUNTED_ONLY],
    });

    const superseded = await sdk.verifyElection(v.electionId, { receipt: firstReceipt });
    expect(superseded.verdict).toBe('verified');
    // Proof checking is optional in a browser; a run without it says so.
    expect(superseded.warnings).toEqual([S.BALLOT_PROOFS_NOT_CHECKED]);
    expect(superseded.receipt).toMatchObject({
      pkgDigest: firstReceipt.pkgDigest,
      logged: true,
      finalForVoter: false,
      counted: false,
      pinned: true,
    });
    const final = await sdk.verifyElection(v.electionId, { receipt: finalReceipt });
    expect(final.receipt).toMatchObject({
      logged: true,
      finalForVoter: true,
      counted: true,
      pinned: true,
    });

    for (const r of [finalReceipt, browserReceipt]) {
      const light = await sdk.checkReceipt(r);
      expect(light).toMatchObject({ verdict: 'verified', checkKind: 'light' });
      expect(light.receipt).toMatchObject({ pkgDigest: r.pkgDigest, counted: true });
    }
    for (const r of [firstReceipt, neverLogged]) {
      const light = await sdk.checkReceipt(r);
      expect(light).toMatchObject({ verdict: 'verified', checkKind: 'light' });
      expect(light.receipt).toMatchObject({ pkgDigest: r.pkgDigest, counted: false });
    }
    const unsent = await sdk.verifyElection(v.electionId, { receipt: neverLogged });
    expect(unsent.receipt).toMatchObject({ logged: false, counted: false });
  });

  it('2. a CSP election: credentials, a CastAtBehind recast, verified result', async () => {
    const cspKey = await key();
    const csp = await sdkFor(hubUrl, { signer: cspKey });
    const organizer = await sdkFor(hubUrl, { trustedWardens: trusted, signer: await key() });
    const created = await organizer.createElection({
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + HOUR_MS),
      eligibility: { type: 'csp', cspPublicKey: await cspKey.getPublicKey(), maxVoters: 8 },
      ballot: { mode: CSP_MODE },
    });
    const id = created.electionId;
    await organizer.waitForReady(id);

    const voterKeys = await Promise.all(CSP_VOTES.map(() => key()));
    const voters = await Promise.all(
      voterKeys.map(k => sdkFor(hubUrl, { trustedWardens: trusted, signer: k }))
    );
    const credentials = await Promise.all(
      voters.map(async v => {
        const voterId = await v.voter.getVoterId();
        const credential = await csp.csp.issueCredential({ electionId: id, voterId });
        const weight = await csp.csp.verifyCredential(credential, {
          cspPublicKey: await cspKey.getPublicKey(),
          electionId: id,
          voterId,
        });
        expect(weight).toBe(1n);
        return credential;
      })
    );

    const envelopes: Uint8Array[] = [];
    const onBuilt = (b: Sdk.BuiltBallot) => void envelopes.push(b.envelope);
    // The first ballot of voter 0 is signed by a device clock 120 s ahead.
    const ahead = await sdkFor(hubUrl, {
      trustedWardens: trusted,
      signer: voterKeys[0],
      clock: () => S.systemClock() + 120,
    });
    const early = await ahead.castBallot(
      { electionId: id, votes: CSP_VOTES[0], credential: credentials[0] },
      { onBuilt }
    );
    expect(early).toMatchObject({ status: 'queued', recast: false });
    const casts = await pool(
      4,
      voters
        .slice(1)
        .map(
          (v, i) => () =>
            v.castBallot(
              { electionId: id, votes: CSP_VOTES[i + 1], credential: credentials[i + 1] },
              { onBuilt }
            )
        )
    );
    const recast = await voters[0].castBallot(
      { electionId: id, votes: CSP_RECAST, credential: credentials[0] },
      { onBuilt }
    );
    expect(recast).toMatchObject({ status: 'queued', recast: true });
    expect(recast.castAt).toBeGreaterThanOrEqual(early.castAt);
    // Two envelopes for the recast call: the refused one and the one signed and proven again.
    expect(envelopes).toHaveLength(CSP_VOTES.length + 2);

    await organizer.closeElection(id);
    const result = await organizer.waitForResult(id, { verify: true, timeoutMs: RESULT_MS });
    const expected = sumFields(
      CSP_VOTES.map((votes, i) => ({ votes: i === 0 ? CSP_RECAST : votes, weight: 1 }))
    );
    expect(result).toMatchObject({ state: 'finished', trust: 'verified', fieldTally: expected });
    expect(result.report).toMatchObject({
      verdict: 'verified',
      ballotProofsChecked: false,
      warnings: [S.BALLOT_PROOFS_NOT_CHECKED],
      error: null,
    });
    const tally = (result.tally ?? []).map(String);

    const verifier = await sdkFor(hubUrl, { trustedWardens: trusted });
    const report = await verifier.verifyElection(id);
    expect(report).toMatchObject({ verdict: 'verified', tally });
    const decoded = await verifier.verifier.decodeTally(id, tally, {
      paramsDigest: report.paramsDigest ?? undefined,
    });
    expect(decoded).toMatchObject({ fields: expected.map(String), authenticated: true });
    const superseded = await verifier.verifyElection(id, { receipt: early.receipt });
    expect(superseded.receipt).toMatchObject({
      logged: true,
      finalForVoter: false,
      counted: false,
    });

    finished.push(id);
    runs.csp = {
      name: 'csp',
      electionId: id,
      envelopes,
      revote: [early.receipt, recast.receipt],
      receipts: [...casts.map(c => c.receipt), early.receipt, recast.receipt],
      tally,
      fieldTally: expected.map(String),
    };
  });

  it('2. AC8: every layout in census and CSP mode, proven, verified and read per layout', async () => {
    type Planned = {
      spec: (typeof LAYOUTS)[number];
      eligibility: 'census' | 'csp';
      organizer: Sdk.WardensSDK;
      id: string;
      voters: { sdk: Sdk.WardensSDK; credential?: Uint8Array }[];
    };
    const cspKey = await key();
    const csp = await sdkFor(hubUrl, { signer: cspKey });
    const cspPublicKey = await cspKey.getPublicKey();
    // Every election first, so the key ceremonies run while the next ones are created.
    const planned: Planned[] = [];
    for (const spec of LAYOUTS) {
      for (const eligibility of ['census', 'csp'] as const) {
        const voterKeys = await Promise.all(spec.answers.map(() => key()));
        const organizer = await sdkFor(hubUrl, { trustedWardens: trusted, signer: await key() });
        const kind = spec.layout.type;
        // No `ballot`: the mode is the layout's (modeOfLayout) and maxWeight 1.
        const created = await organizer.createElection({
          nu: 3,
          theta: 2,
          quorumQ: 2,
          end: new Date(Date.now() + HOUR_MS),
          eligibility:
            eligibility === 'csp'
              ? { type: 'csp', cspPublicKey, maxVoters: 4 }
              : {
                  type: 'census',
                  voters: await Promise.all(
                    voterKeys.map(async k => ({ publicKey: await k.getPublicKey() }))
                  ),
                },
          metadata: {
            title: `AC8 ${kind} ${eligibility}`,
            description: `One ${kind} question.`,
            layout: spec.layout,
            access: eligibility === 'csp' ? 'open' : 'links',
            ...(eligibility === 'csp' ? { gate: 'http://localhost:8095' } : {}),
          },
        });
        expect(created.metadataUploaded).toBe(true);
        const voters = await Promise.all(
          voterKeys.map(async k => {
            const sdk = await sdkFor(hubUrl, { trustedWardens: trusted, signer: k });
            if (eligibility === 'census') return { sdk };
            const voterId = await sdk.voter.getVoterId();
            const credential = await csp.csp.issueCredential({
              electionId: created.electionId,
              voterId,
            });
            return { sdk, credential };
          })
        );
        planned.push({ spec, eligibility, organizer, id: created.electionId, voters });
      }
    }

    // The voters read the checked description, encode their answers and prove their ballots.
    const docs = new Map<string, Sdk.MetadataDocument>();
    for (const p of planned) {
      await p.organizer.waitForReady(p.id);
      const doc = await p.organizer.api.elections.metadata(p.id);
      if (!doc) throw new Error(`${p.id} has no description`);
      expect(doc.layout.kind).toBe(p.spec.layout.type);
      expect(S.modeOfLayout(doc.layout)).toEqual(S.modeOfLayout(p.spec.layout));
      docs.set(p.id, doc);
    }
    const tasks = planned.flatMap(p =>
      p.voters.map((v, i) => async () => {
        const doc = docs.get(p.id) as Sdk.MetadataDocument;
        const votes = await S.encodeAnswers(doc, p.spec.answers[i], { runtime });
        const cast = await v.sdk.castBallot({ electionId: p.id, votes, credential: v.credential });
        expect(cast.status).toBe('queued');
        return cast;
      })
    );
    await pool(4, tasks);

    for (const p of planned) await p.organizer.closeElection(p.id);
    await Promise.all(
      planned.map(async p => {
        const what = `${p.spec.layout.type} ${p.eligibility}`;
        const result = await p.organizer.waitForResult(p.id, {
          verify: { checkBallotProofs: true },
          timeoutMs: RESULT_MS,
        });
        expect(result, what).toMatchObject({
          state: 'finished',
          trust: 'verified',
          fieldTally: p.spec.values,
        });
        expect(result.report, what).toMatchObject({
          verdict: 'verified',
          checkKind: 'fullWithProofs',
          ballotProofsChecked: true,
          warnings: [PROOFS_COUNTED_ONLY],
        });
        const view = await p.organizer.api.elections.result(p.id);
        expect(view.countedCount, what).toBe(p.voters.length);
        const read = await S.decodeTally(
          docs.get(p.id) as Sdk.MetadataDocument,
          view.tally ?? [],
          view.countedCount ?? 0,
          { runtime }
        );
        expect(read.kind, what).toBe(p.spec.layout.type);
        expect(read.consistent, what).toBe(true);
        expect(read.blank, what).toBe(p.spec.layout.type === 'single');
        expect(
          read.options.map(o => o.value),
          what
        ).toEqual(p.spec.values);
        read.options.forEach((o, i) => {
          const share = p.spec.shares[i];
          if (share === null) expect(o.share, what).toBeNull();
          else expect(o.share, what).toBeCloseTo(share, 9);
        });
        expect(
          read.options.map(o => o.notApproved),
          what
        ).toEqual(p.spec.notApproved ?? p.spec.values.map(() => null));
        finished.push(p.id);
        layoutRuns.push({
          layout: p.spec.layout.type,
          eligibility: p.eligibility,
          electionId: p.id,
          fieldTally: p.spec.values.map(String),
        });
      })
    );
  });

  it("2. AC8: a description whose layout is not the election's mode is never shown", async () => {
    const organizer = await sdkFor(hubUrl, { trustedWardens: trusted, signer: await key() });
    const voter = await key();
    // The yes/no description, under the ballot mode of a single choice among its statements.
    const built = await S.buildMetadata(
      {
        title: 'AC8 mismatch',
        description: 'Not the ballot it describes.',
        layout: { type: 'yesno', statements: ['S1', 'S2', 'S3'].map(option) },
        access: 'links',
      },
      { runtime }
    );
    const single = S.modeOfLayout({ type: 'single', options: ['S1', 'S2', 'S3'].map(option) });
    // createElection refuses the pair before signing; only a hand-made draft gets this far.
    await expect(
      organizer.createElection({
        nu: 3,
        theta: 2,
        quorumQ: 2,
        end: new Date(Date.now() + HOUR_MS),
        eligibility: { type: 'census', voters: [{ publicKey: await voter.getPublicKey() }] },
        ballot: { mode: single },
        metadata: {
          title: 'AC8 mismatch',
          description: 'Not the ballot it describes.',
          layout: { type: 'yesno', statements: ['S1', 'S2', 'S3'].map(option) },
          access: 'links',
        },
      })
    ).rejects.toMatchObject({ name: 'InvalidInputError', reason: 'ballot' });
    const prepared = await organizer.organizer.prepareElection({
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + HOUR_MS),
      eligibility: { type: 'census', voters: [{ publicKey: await voter.getPublicKey() }] },
      ballot: { mode: single },
      organizerNonce: built.nonce,
    });
    const created = await organizer.organizer.submitElection(prepared);
    const id = created.electionId;
    await organizer.waitForReady(id);
    leftReady.push(id);
    // The SDK checks the bytes first and sends nothing.
    await expect(organizer.organizer.uploadMetadata(id, built.bytes)).rejects.toMatchObject({
      name: 'VerificationError',
      reason: 'metadata_mismatch',
    });
    // The hub only checks the nonce, so a raw upload is stored, and every reader refuses it.
    const res = await fetch(`${hubUrl}/v1/elections/${id}/metadata`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: built.bytes as BodyInit,
    });
    expect(res.status).toBeLessThan(300);
    expect(await organizer.api.elections.metadataBytes(id)).toEqual(built.bytes);
    await expect(organizer.api.elections.metadata(id)).rejects.toMatchObject({
      name: 'VerificationError',
      reason: 'metadata_mismatch',
    });
  });

  it('3. the JSON API: lists, pages, superseded, search and the served OpenAPI document', async () => {
    const committed: unknown = JSON.parse(await readFile(OPENAPI, 'utf8'));
    const api = (await sdkFor(hubUrl)).api;
    const info = await api.info();
    expect(info).toMatchObject({ wardens: 3, wardensConnected: 3 });
    expect(S.stateCount(info, 'finished')).toBe(finished.length);
    const done = await api.elections.list({ state: 'finished', limit: 100 });
    expect(done.elections.map(e => e.electionId).sort()).toEqual([...finished].sort());
    const one = await api.elections.list({ state: 'finished', limit: 1 });
    expect(one.elections).toHaveLength(1);
    expect(one.pagination).toMatchObject({ totalItems: finished.length, currentPage: 0 });
    expect(one.pagination.nextPage).toBe(finished.length > 1 ? 1 : null);
    const ready = await api.elections.list({ state: 'ready' });
    expect(ready.elections.map(e => e.electionId)).toEqual(leftReady);
    for (const r of [run('census'), run('csp')]) {
      const detail = await api.elections.get(r.electionId);
      expect(detail).toMatchObject({
        electionId: r.electionId,
        state: 'finished',
        nu: 3,
        theta: 2,
      });
      expect(detail.ballotCount).toBe(r.receipts.length);

      // Pages of one batch and of two ballots walk the whole log.
      const batches: Sdk.BatchSummary[] = [];
      for (let page = 0; ; page++) {
        const p = await api.elections.batches(r.electionId, { page, limit: 1 });
        batches.push(...p.batches);
        expect(p.pagination.totalItems).toBe(detail.batchCount);
        if (p.pagination.nextPage === null) break;
      }
      expect(batches.map(b => b.batchNo)).toEqual(batches.map((_, i) => i));
      const ballots: Sdk.BallotSummary[] = [];
      for (const b of batches) {
        expect(
          (await api.elections.batch(r.electionId, b.batchNo)).signerIndices.length
        ).toBeGreaterThanOrEqual(2);
        for (let page = 0; ; page++) {
          const p = await api.elections.batchBallots(r.electionId, b.batchNo, { page, limit: 2 });
          ballots.push(...p.ballots);
          if (p.pagination.nextPage === null) break;
        }
      }
      expect(ballots.map(b => b.pkgDigest).sort()).toEqual(r.receipts.map(x => x.pkgDigest).sort());
      const [first, final] = r.revote;
      const row = (digest: string) => ballots.find(b => b.pkgDigest === digest);
      expect(row(first.pkgDigest)).toMatchObject({ superseded: true, counted: false });
      expect(row(final.pkgDigest)).toMatchObject({ superseded: false, counted: true });
      expect(ballots.filter(b => b.superseded)).toHaveLength(1);

      expect(await api.elections.ballot(r.electionId, final.pkgDigest)).toMatchObject({
        status: 'logged',
      });
      expect(await api.elections.ballot(r.electionId, '00'.repeat(32))).toMatchObject({
        status: 'unknown',
      });
      expect((await api.elections.result(r.electionId)).tally).toEqual(r.tally);
      expect((await api.elections.exclusions(r.electionId)).pagination.totalItems).toBe(0);
      expect((await api.elections.complaints(r.electionId)).pagination.totalItems).toBe(0);
      expect((await api.wardens.list()).wardens).toHaveLength(3);
      expect(await api.search(r.electionId)).toContainEqual(
        expect.objectContaining({ type: 'election', electionId: r.electionId })
      );
      expect(await api.search(`${r.electionId}/${final.pkgDigest}`)).toContainEqual(
        expect.objectContaining({
          type: 'ballot',
          electionId: r.electionId,
          pkgDigest: final.pkgDigest,
        })
      );
      await expect(api.elections.get('ab'.repeat(32))).rejects.toMatchObject({ apiCode: 4040 });
    }
    const served: unknown = JSON.parse(
      new TextDecoder().decode(await rawGet(`${hubUrl}/explorer/v1/openapi.json`))
    );
    expect(served).toEqual(committed);
  });

  it('3. no delivery ciphertext of any built envelope is served by any route', async () => {
    const reader = await loadCiphertextReader();
    const committed = JSON.parse(await readFile(OPENAPI, 'utf8')) as {
      paths: Record<string, unknown>;
    };
    const templates = new Set<string>();
    let scanned = 0;

    for (const r of [run('census'), run('csp')]) {
      const info = await rawGet(`${hubUrl}/v1/elections/${r.electionId}`);
      const cts = reader.ciphertexts(info, r.electionId, trusted, r.envelopes);
      // One ciphertext per committee warden in each envelope.
      expect(cts.map(c => c.length)).toEqual(r.envelopes.map(() => 3));
      const patterns = cts.flat().flatMap(leakPatterns);
      const ctBytes = cts.flat().map(c => Buffer.from(c.slice(0, 64), 'hex'));
      // The scan can see them: each envelope holds its own ciphertexts' bytes.
      cts.forEach((list, i) => {
        const envelope = Buffer.from(r.envelopes[i]);
        for (const c of list) expect(envelope.includes(Buffer.from(c, 'hex'))).toBe(true);
      });

      const id = r.electionId;
      const json = async (template: string, path: string) => {
        templates.add(template);
        const text = new TextDecoder().decode(await rawGet(`${hubUrl}/explorer/v1${path}`));
        scanned++;
        for (const p of patterns)
          expect(text.includes(p), `${path} serves a ciphertext`).toBe(false);
        return JSON.parse(text) as Record<string, unknown>;
      };
      const binary = async (path: string) => {
        const bytes = Buffer.from(await rawGet(`${hubUrl}${path}`));
        scanned++;
        for (const ct of ctBytes)
          expect(bytes.includes(ct), `${path} serves a ciphertext`).toBe(false);
      };

      await json('/explorer/v1/info', '/info');
      await json('/explorer/v1/metrics', '/metrics');
      await json('/explorer/v1/openapi.json', '/openapi.json');
      const wardens = (await json('/explorer/v1/wardens', '/wardens?limit=100')) as {
        wardens: { wardenId: string }[];
      };
      await json('/explorer/v1/wardens/{wardenId}', `/wardens/${wardens.wardens[0].wardenId}`);
      await json('/explorer/v1/elections', '/elections?limit=100');
      await json('/explorer/v1/elections', '/elections?state=finished');
      await json('/explorer/v1/elections/{electionId}', `/elections/${id}`);
      await json('/explorer/v1/elections/{electionId}/result', `/elections/${id}/result`);
      await json('/explorer/v1/elections/{electionId}/exclusions', `/elections/${id}/exclusions`);
      await json('/explorer/v1/elections/{electionId}/complaints', `/elections/${id}/complaints`);
      await json('/explorer/v1/search', `/search?q=${id}`);
      await json('/explorer/v1/elections/{electionId}/activity', `/elections/${id}/activity`);
      // These elections have no description: the 404 answer is scanned too.
      templates.add('/explorer/v1/elections/{electionId}/metadata');
      const absent = await fetch(`${hubUrl}/explorer/v1/elections/${id}/metadata`);
      expect(absent.status).toBe(404);
      const absentText = await absent.text();
      scanned++;
      for (const p of patterns) expect(absentText.includes(p)).toBe(false);
      // The network holds no group: the group route's 404 and the binary group reads are scanned.
      templates.add('/explorer/v1/groups/{groupId}');
      const noGroup = await fetch(`${hubUrl}/explorer/v1/groups/${id}`);
      expect(noGroup.status).toBe(404);
      const noGroupText = await noGroup.text();
      scanned++;
      for (const p of patterns) expect(noGroupText.includes(p)).toBe(false);
      await binary(`/v1/elections/${id}/group`);
      await binary(`/v1/groups/${id}`);
      const page = (await json(
        '/explorer/v1/elections/{electionId}/batches',
        `/elections/${id}/batches?limit=100`
      )) as { batches: { batchNo: number }[] };
      for (const { batchNo } of page.batches) {
        await json(
          '/explorer/v1/elections/{electionId}/batches/{batchNo}',
          `/elections/${id}/batches/${batchNo}`
        );
        await json(
          '/explorer/v1/elections/{electionId}/batches/{batchNo}/ballots',
          `/elections/${id}/batches/${batchNo}/ballots?limit=100`
        );
        await binary(`/v1/elections/${id}/batches/${batchNo}`);
        await binary(`/v1/elections/${id}/batches/${batchNo}/packages`);
      }
      // The policy is public: it binds the signed params and holds no ballot.
      await binary(`/v1/elections/${id}/policy`);
      for (const { pkgDigest } of [...r.receipts, neverLogged]) {
        await json(
          '/explorer/v1/elections/{electionId}/ballots/{pkgDigest}',
          `/elections/${id}/ballots/${pkgDigest}`
        );
        await json('/explorer/v1/search', `/search?q=${id}/${pkgDigest}`);
      }
      for (const { pkgDigest } of r.receipts)
        await binary(`/v1/elections/${id}/packages/${pkgDigest}`);
    }
    expect([...templates].sort()).toEqual(Object.keys(committed.paths).sort());
    expect(scanned).toBeGreaterThan(50);
  });

  it('4. a tampered result is refuted, through the same proxy that passes the real one', async () => {
    for (const r of [run('census'), run('csp')]) {
      const passthrough = await startTamperProxy(hubUrl, () => null);
      const flipped = await startTamperProxy(hubUrl, flipFirstTallyValue(r.electionId, r.tally));
      try {
        const honest = await sdkFor(passthrough.url, { trustedWardens: trusted });
        expect(await honest.verifyElection(r.electionId)).toMatchObject({
          verdict: 'verified',
          tally: r.tally,
        });

        const tampered = await sdkFor(flipped.url, { trustedWardens: trusted });
        const report = await tampered.verifyElection(r.electionId);
        expect(report.verdict).toBe('refuted');
        expect(report.error).toBeTruthy();
        expect(flipped.tampered).toContain(`/v1/elections/${r.electionId}/result`);
        expect(flipped.errors).toEqual([]);

        // The native verifier refutes the same bytes (exit 1).
        const native = await runCli(cli, [
          'verify',
          'election',
          '--hub',
          flipped.url,
          '--trusted',
          trustedFile,
          '--election',
          r.electionId,
          '--no-proofs',
        ]);
        expect(native.code).toBe(1);
        expect(native.report.verdict).toBe('refuted');
      } finally {
        await passthrough.close();
        await flipped.close();
      }
    }
  });

  it('5. the explorer serves the shipped verifier and the hub; the hub answers CORS', async () => {
    const page = await fetch(`${explorerUrl}/`);
    expect(page.status).toBe(200);
    // The page itself carries the security headers, not only the assets (nginx add_header).
    for (const path of ['/', '/elections/abc', '/runtime-config.js']) {
      const { headers } = await fetch(`${explorerUrl}${path}`, { method: 'HEAD' });
      expect(headers.get('x-frame-options'), path).toBe('SAMEORIGIN');
      expect(headers.get('x-content-type-options'), path).toBe('nosniff');
      expect(headers.get('referrer-policy'), path).toBe('no-referrer');
    }
    const html = await page.text();
    const config = await (await fetch(`${explorerUrl}/runtime-config.js`)).text();
    for (const hub of ['Test hub=', '/trusted/hub.txt']) expect(config).toContain(hub);
    expect(config).not.toMatch(/stock|verified hub/i);
    expect(await (await fetch(`${explorerUrl}/trusted/hub.txt`)).text()).toBe(trusted);

    // The `.wasm` the explorer loads is the shipped production build, byte for byte.
    const assets = new Set<string>();
    const pending = [...html.matchAll(/\/assets\/[\w.-]+\.js/g)].map(m => m[0]);
    let wasm: string | undefined;
    while (pending.length > 0 && !wasm) {
      const asset = pending.pop() as string;
      if (assets.has(asset)) continue;
      assets.add(asset);
      const text = await (await fetch(`${explorerUrl}${asset}`)).text();
      wasm = /wardens_sdk_wasm_bg-[\w-]+\.wasm/.exec(text)?.[0];
      for (const m of text.matchAll(/assets\/[\w.-]+\.js/g)) pending.push(`/${m[0]}`);
      for (const m of text.matchAll(/"\.\/([\w.-]+\.js)"/g)) pending.push(`/assets/${m[1]}`);
    }
    expect(wasm, 'the explorer bundle references the wasm').toBeTruthy();
    const served = await fetch(`${explorerUrl}/assets/${wasm}`);
    expect(served.headers.get('content-type')).toBe('application/wasm');
    const shipped = JSON.parse(
      await readFile(new URL('../../wasm/manifest.json', import.meta.url), 'utf8')
    ) as { sha256: string; variant: string };
    expect(shipped.variant).toBe('production');
    const digest = createHash('sha256')
      .update(new Uint8Array(await served.arrayBuffer()))
      .digest('hex');
    expect(digest).toBe(shipped.sha256);

    // Reads and the ballot POST carry CORS headers for any origin here; the warden session never.
    const origin = { Origin: 'http://elsewhere.example' };
    const read = await fetch(`${hubUrl}/explorer/v1/info`, { headers: origin });
    expect(read.headers.get('access-control-allow-origin')).toBe('*');
    expect(read.headers.get('access-control-expose-headers')).toContain('retry-after');
    const id = run('census').electionId;
    for (const route of ['batches', 'policy']) {
      const preflight = await fetch(`${hubUrl}/v1/elections/${id}/${route}`, {
        method: 'OPTIONS',
        headers: {
          ...origin,
          'Access-Control-Request-Method': route === 'batches' ? 'POST' : 'GET',
        },
      });
      expect(preflight.headers.get('access-control-allow-origin'), route).toBe('*');
    }
    // An election is created under the protocol header, so a browser organizer may send it.
    const create = await fetch(`${hubUrl}/v1/elections`, {
      method: 'OPTIONS',
      headers: {
        ...origin,
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type, wardens-protocol',
      },
    });
    expect(create.headers.get('access-control-allow-origin')).toBe('*');
    expect(create.headers.get('access-control-allow-headers')?.toLowerCase()).toContain(
      'wardens-protocol'
    );
    const session = await fetch(`${hubUrl}/v1/wardens/session`, { headers: origin });
    expect(session.headers.get('access-control-allow-origin')).toBeNull();
  });

  it('6. the native wardens-cli gives the verdicts and the tallies the SDK verified', async () => {
    const args = (id: string, ...more: string[]) => [
      'verify',
      'election',
      '--hub',
      hubUrl,
      '--trusted',
      trustedFile,
      '--election',
      id,
      ...more,
    ];
    for (const r of [run('census'), run('csp')]) {
      const sdk = await sdkFor(hubUrl, { trustedWardens: trusted });
      // The CLI checks every proof by default; the browser only when asked.
      const wasm = await sdk.verifyElection(r.electionId, { checkBallotProofs: true });
      const native = await runCli(cli, args(r.electionId));
      expect(native.code).toBe(0);
      expect(comparable(native.report)).toEqual(comparable(wasm));
      expect(native.report.tally).toEqual(r.tally);
      expect(native.report.warnings).toEqual([PROOFS_COUNTED_ONLY]);
      const light = await runCli(cli, args(r.electionId, '--no-proofs'));
      expect(light.code).toBe(0);
      expect(comparable(light.report)).toEqual(comparable(await sdk.verifyElection(r.electionId)));
      expect(light.report.warnings).toEqual([S.BALLOT_PROOFS_NOT_CHECKED]);
    }

    const v = run('census');
    const sdk = await sdkFor(hubUrl, { trustedWardens: trusted });
    for (const [name, receipt] of [
      ['counted', v.revote[1]],
      ['superseded', v.revote[0]],
      ['never-logged', neverLogged],
    ] as const) {
      const file = join(out, `receipt-${name}.json`);
      await writeFile(file, JSON.stringify(receipt));
      const native = await runCli(cli, [
        'verify',
        'receipt',
        '--hub',
        hubUrl,
        '--trusted',
        trustedFile,
        '--receipt',
        file,
      ]);
      // A receipt proven not in the counted set exits 3, so `&& echo counted` cannot pass.
      expect(native.code, name).toBe(name === 'counted' ? 0 : 3);
      expect(comparable(native.report)).toEqual(comparable(await sdk.checkReceipt(receipt)));
      expect(native.report.receipt?.counted).toBe(name === 'counted');
    }
  });

  it('writes the results the explorer suite and the hub test read', async () => {
    const entry = (r: HubRun) => ({
      hubUrl,
      electionId: r.electionId,
      tally: r.tally,
      fieldTally: r.fieldTally,
      revote: { first: r.revote[0].pkgDigest, final: r.revote[1].pkgDigest },
      ballots: r.receipts.length,
    });
    const census = run('census');
    await writeFile(
      join(out, 'demo.json'),
      JSON.stringify(
        { census: entry(census), csp: entry(run('csp')), layouts: layoutRuns, ready: leftReady },
        null,
        2
      )
    );
    const receiptFile = join(out, 'receipt.json');
    await writeFile(receiptFile, JSON.stringify(census.revote[1]));
    await writeFile(
      join(out, 'hub.env'),
      [
        `HUB_URL=${hubUrl}`,
        `ELECTION_ID=${census.electionId}`,
        `TRUSTED_LIST=${trustedFile}`,
        `EXPECTED_TALLY=${census.tally.join(',')}`,
        `RECEIPT_FILE=${receiptFile}`,
      ].join('\n')
    );
  });
});
