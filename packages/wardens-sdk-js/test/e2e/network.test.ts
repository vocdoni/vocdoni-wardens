/**
 * The SDK end to end on the docker test network (SDK spec §11 e2e; run by docker/e2e.sh). Skipped
 * unless WARDENS_E2E=1, which then requires every variable below.
 *
 *   STOCK_HUB_URL, VERIFIED_HUB_URL   the hubs
 *   TRUSTED_DIR                       holds stock.txt and verified.txt, the trusted lists
 *   POLICY_DIR                        the policy directory shared by the verified hub and wardens
 *   WARDENS_CLI                       the native `wardens-cli`, for the parity step
 *   EXPLORER_URL                      the explorer, as this container reaches it
 *   E2E_OUT                           where demo.json, the receipts and hub-*.env are written
 *
 * The SDK under test is the built package (dist/), with its node worker and shipped `.wasm`.
 */
import { createHash } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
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

/** Verified ballots: three fields of 0..5 whose sum is at most 12, weighted by the census. */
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
const VERIFIED_WEIGHTS = [1, 2, 1, 2, 1, 1, 2, 1];
const VERIFIED_VOTES = [
  [5, 0, 0],
  [1, 2, 3],
  [0, 0, 5],
  [2, 2, 2],
  [3, 1, 0],
  [0, 5, 5],
  [4, 4, 4],
  [1, 0, 1],
];
const VERIFIED_REVOTE = [0, 1, 5];
const BROWSER_VOTES = [2, 3, 1];
const STOCK_VOTES = [
  [1, 0, 2],
  [0, 3, 1],
  [5, 5, 5],
  [2, 0, 0],
  [0, 0, 4],
  [1, 1, 1],
  [3, 2, 0],
  [0, 4, 2],
];
const STOCK_RECAST = [4, 0, 3];

const sumFields = (ballots: readonly { votes: readonly number[]; weight: number }[]) =>
  ballots.reduce((acc, b) => acc.map((v, i) => v + BigInt(b.votes[i] * b.weight)), [0n, 0n, 0n]);

/** Runs `tasks` with at most `limit` at once: each verified ballot proves in a worker of its own. */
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
  name: 'stock' | 'verified';
  hubUrl: string;
  trusted: string;
  trustedFile: string;
  electionId: string;
  /** Every envelope built for this election, sent or not. */
  envelopes: Uint8Array[];
  /** The receipts of the voter who voted twice: [replaced, final]. */
  revote: [Sdk.Receipt, Sdk.Receipt];
  /** Every logged ballot. */
  receipts: Sdk.Receipt[];
  tally: string[];
  /** A verified election's tally per ballot field; `tally` is then its packed lanes. */
  fieldTally: string[] | null;
}

describe.skipIf(!E2E)('the SDK on the docker test network', () => {
  let S: typeof Sdk;
  let runtime: Sdk.WardensRuntime;
  let stockHub: string;
  let verifiedHub: string;
  let lists: { stock: string; verified: string };
  let listFiles: { stock: string; verified: string };
  let policyDir: string;
  let cli: string;
  let explorerUrl: string;
  let out: string;
  let browser: BrowserVoter | undefined;
  const sdks: Sdk.WardensSDK[] = [];
  const keys: Sdk.LocalSigner[] = [];
  const runs: Partial<Record<'stock' | 'verified', HubRun>> = {};
  let neverLogged: Sdk.Receipt;
  let browserReceipt: Sdk.Receipt;

  const sdkFor = async (hubUrl: string, config: Partial<Sdk.WardensSDKConfig> = {}) => {
    const sdk = new S.WardensSDK({ hubUrl, runtime, ...config });
    sdks.push(sdk);
    await sdk.init();
    return sdk;
  };
  const key = async () => {
    const k = await S.LocalSigner.generate({ runtime });
    keys.push(k);
    return k;
  };
  const run = (name: 'stock' | 'verified') => {
    const r = runs[name];
    if (!r) throw new Error(`the ${name} election did not run`);
    return r;
  };
  const rawGet = async (url: string) => {
    const res = await fetch(url);
    expect(res.status, url).toBe(200);
    return new Uint8Array(await res.arrayBuffer());
  };

  // The policy file goes in through a temporary name and a rename, so no reader sees half of it.
  const installPolicy = async (policy: Sdk.PolicyFile) => {
    const tmp = join(policyDir, `.${policy.fileName}.tmp`);
    await writeFile(tmp, policy.bytes);
    await rename(tmp, join(policyDir, policy.fileName));
  };

  beforeAll(async () => {
    stockHub = need('STOCK_HUB_URL');
    verifiedHub = need('VERIFIED_HUB_URL');
    const trustedDir = need('TRUSTED_DIR');
    policyDir = need('POLICY_DIR');
    cli = need('WARDENS_CLI');
    explorerUrl = need('EXPLORER_URL');
    out = need('E2E_OUT');
    await mkdir(out, { recursive: true });
    listFiles = {
      stock: join(trustedDir, 'stock.txt'),
      verified: join(trustedDir, 'verified.txt'),
    };
    lists = {
      stock: await readFile(listFiles.stock, 'utf8'),
      verified: await readFile(listFiles.verified, 'utf8'),
    };
    S = (await import(DIST.href)) as typeof Sdk;
    runtime = S.createRuntime();
  });

  afterAll(async () => {
    await browser?.close();
    for (const sdk of sdks) await sdk.destroy();
    for (const k of keys) await k.destroy();
    await runtime?.destroy();
  });

  it('1. a verified census election: revote, browser voter, verified result and receipts', async () => {
    const hubUrl = verifiedHub;
    const trusted = lists.verified;
    browser = await startBrowserVoter();
    const browserPk = await browser.generateKey();

    const organizerKey = await key();
    const voterKeys = await Promise.all(VERIFIED_WEIGHTS.map(() => key()));
    const census: Sdk.CensusVoter[] = await Promise.all(
      voterKeys.map(async (k, i) => ({
        publicKey: await k.getPublicKey(),
        weight: VERIFIED_WEIGHTS[i],
      }))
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
        ballot: { type: 'verified', mode: MODE, maxWeight: 4 },
      },
      { installPolicy, onProgress: s => stages.push(s) }
    );
    expect(stages).toEqual([
      'policy-install',
      'policy-wait',
      'warden-delay',
      'signing',
      'submitting',
    ]);
    const id = created.electionId;
    const ready = await organizer.waitForReady(id);
    expect(ready.paramsHex).toBe(created.paramsHex);

    // Step 5: a wrong list and no list are refused before any ballot is built.
    const wrong = await sdkFor(hubUrl, { trustedWardens: lists.stock, signer: voterKeys[7] });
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
    const casts = await pool(
      4,
      voters.map(
        (v, i) => () => v.castBallot({ electionId: id, votes: VERIFIED_VOTES[i] }, { onBuilt })
      )
    );
    for (const c of casts) {
      expect(c.status).toBe('queued');
      expect(c.recast).toBe(false);
    }
    const revote = await voters[0].castBallot(
      { electionId: id, votes: VERIFIED_REVOTE },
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
      timeoutMs: 900_000,
    });
    const expected = sumFields([
      ...VERIFIED_VOTES.map((votes, i) => ({
        votes: i === 0 ? VERIFIED_REVOTE : votes,
        weight: VERIFIED_WEIGHTS[i],
      })),
      { votes: BROWSER_VOTES, weight: 1 },
    ]);
    expect(result).toMatchObject({ state: 'finished', trust: 'verified', fieldTally: expected });
    expect(result.report).toMatchObject({
      verdict: 'verified',
      checkKind: 'fullWithProofs',
      ballotProofsChecked: true,
      verifiedElection: true,
      trustSource: 'user',
      error: null,
    });
    const tally = (result.tally ?? []).map(String);
    expect(result.report?.tally).toEqual(tally);

    const counted = await voters[0].waitForBallotStatus(id, revote.pkgDigest, {
      target: 'counted',
    });
    expect(counted).toMatchObject({ status: 'counted', certified: true });

    runs.verified = {
      name: 'verified',
      hubUrl,
      trusted,
      trustedFile: listFiles.verified,
      electionId: id,
      envelopes,
      revote: [casts[0].receipt, revote.receipt],
      receipts: [...casts.map(c => c.receipt), revote.receipt, browserReceipt],
      tally,
      fieldTally: expected.map(String),
    };
  });

  it('1. receipts: counted, superseded through the full check, not in the counted set', async () => {
    const v = run('verified');
    const sdk = await sdkFor(v.hubUrl, { trustedWardens: v.trusted });
    const [firstReceipt, finalReceipt] = v.revote;

    const full = await sdk.verifyElection(v.electionId, { checkBallotProofs: true });
    expect(full).toMatchObject({
      verdict: 'verified',
      checkKind: 'fullWithProofs',
      tally: v.tally,
    });

    const superseded = await sdk.verifyElection(v.electionId, { receipt: firstReceipt });
    expect(superseded.verdict).toBe('verified');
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

  it('2. a stock CSP election: credentials, a CastAtBehind recast, verified result', async () => {
    const hubUrl = stockHub;
    const trusted = lists.stock;
    const cspKey = await key();
    const csp = await sdkFor(hubUrl, { signer: cspKey });
    const organizer = await sdkFor(hubUrl, { trustedWardens: trusted, signer: await key() });
    const created = await organizer.createElection({
      nu: 3,
      theta: 2,
      quorumQ: 2,
      end: new Date(Date.now() + HOUR_MS),
      eligibility: { type: 'csp', cspPublicKey: await cspKey.getPublicKey(), maxVoters: 8 },
      ballot: { type: 'stock', numFields: 3, maxValue: 5 },
    });
    const id = created.electionId;
    await organizer.waitForReady(id);

    const voterKeys = await Promise.all(STOCK_VOTES.map(() => key()));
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
      { electionId: id, votes: STOCK_VOTES[0], credential: credentials[0] },
      { onBuilt }
    );
    expect(early).toMatchObject({ status: 'queued', recast: false });
    const casts = await Promise.all(
      voters
        .slice(1)
        .map((v, i) =>
          v.castBallot(
            { electionId: id, votes: STOCK_VOTES[i + 1], credential: credentials[i + 1] },
            { onBuilt }
          )
        )
    );
    const recast = await voters[0].castBallot(
      { electionId: id, votes: STOCK_RECAST, credential: credentials[0] },
      { onBuilt }
    );
    expect(recast).toMatchObject({ status: 'queued', recast: true });
    expect(recast.castAt).toBeGreaterThanOrEqual(early.castAt);
    // Two envelopes for the recast call: the refused one and the one signed again.
    expect(envelopes).toHaveLength(STOCK_VOTES.length + 2);

    await organizer.closeElection(id);
    const result = await organizer.waitForResult(id, { verify: true, timeoutMs: 600_000 });
    const expected = sumFields(
      STOCK_VOTES.map((votes, i) => ({ votes: i === 0 ? STOCK_RECAST : votes, weight: 1 }))
    );
    expect(result).toMatchObject({
      state: 'finished',
      trust: 'verified',
      tally: expected,
      fieldTally: null,
    });
    expect(result.report).toMatchObject({
      verdict: 'verified',
      verifiedElection: false,
      error: null,
    });

    const verifier = await sdkFor(hubUrl, { trustedWardens: trusted });
    const report = await verifier.verifyElection(id);
    expect(report).toMatchObject({ verdict: 'verified', tally: expected.map(String) });
    const superseded = await verifier.verifyElection(id, { receipt: early.receipt });
    expect(superseded.receipt).toMatchObject({
      logged: true,
      finalForVoter: false,
      counted: false,
    });

    runs.stock = {
      name: 'stock',
      hubUrl,
      trusted,
      trustedFile: listFiles.stock,
      electionId: id,
      envelopes,
      revote: [early.receipt, recast.receipt],
      receipts: [...casts.map(c => c.receipt), early.receipt, recast.receipt],
      tally: expected.map(String),
      fieldTally: null,
    };
  });

  it('3. the JSON API: lists, pages, superseded, search and the served OpenAPI document', async () => {
    const committed: unknown = JSON.parse(await readFile(OPENAPI, 'utf8'));
    for (const r of [run('stock'), run('verified')]) {
      const api = (await sdkFor(r.hubUrl)).api;
      const info = await api.info();
      expect(info).toMatchObject({
        verified: r.name === 'verified',
        wardens: 3,
        wardensConnected: 3,
      });
      expect(S.stateCount(info, 'finished')).toBe(1);

      const finished = await api.elections.list({ state: 'finished', limit: 1 });
      expect(finished.elections.map(e => e.electionId)).toEqual([r.electionId]);
      expect(finished.pagination).toMatchObject({ totalItems: 1, currentPage: 0, nextPage: null });
      expect((await api.elections.list({ state: 'ready' })).elections).toEqual([]);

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

      const served: unknown = JSON.parse(
        new TextDecoder().decode(await rawGet(`${r.hubUrl}/explorer/v1/openapi.json`))
      );
      expect(served).toEqual(committed);
    }
  });

  it('3. no delivery ciphertext of any built envelope is served by any route', async () => {
    const reader = await loadCiphertextReader();
    const committed = JSON.parse(await readFile(OPENAPI, 'utf8')) as {
      paths: Record<string, unknown>;
    };
    const templates = new Set<string>();
    let scanned = 0;

    for (const r of [run('stock'), run('verified')]) {
      const info = await rawGet(`${r.hubUrl}/v1/elections/${r.electionId}`);
      const cts = reader.ciphertexts(info, r.electionId, r.trusted, r.envelopes);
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
        const text = new TextDecoder().decode(await rawGet(`${r.hubUrl}/explorer/v1${path}`));
        scanned++;
        for (const p of patterns)
          expect(text.includes(p), `${path} serves a ciphertext`).toBe(false);
        return JSON.parse(text) as Record<string, unknown>;
      };
      const binary = async (path: string) => {
        const bytes = Buffer.from(await rawGet(`${r.hubUrl}${path}`));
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
      const absent = await fetch(`${r.hubUrl}/explorer/v1/elections/${id}/metadata`);
      expect(absent.status).toBe(404);
      const absentText = await absent.text();
      scanned++;
      for (const p of patterns) expect(absentText.includes(p)).toBe(false);
      // The network holds no group: the group route's 404 and the binary group reads are scanned.
      templates.add('/explorer/v1/groups/{groupId}');
      const noGroup = await fetch(`${r.hubUrl}/explorer/v1/groups/${id}`);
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
    for (const r of [run('stock'), run('verified')]) {
      const passthrough = await startTamperProxy(r.hubUrl, () => null);
      const flipped = await startTamperProxy(r.hubUrl, flipFirstTallyValue(r.electionId, r.tally));
      try {
        const honest = await sdkFor(passthrough.url, { trustedWardens: r.trusted });
        expect(await honest.verifyElection(r.electionId)).toMatchObject({
          verdict: 'verified',
          tally: r.tally,
        });

        const tampered = await sdkFor(flipped.url, { trustedWardens: r.trusted });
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
          r.trustedFile,
          '--election',
          r.electionId,
        ]);
        expect(native.code).toBe(1);
        expect(native.report.verdict).toBe('refuted');
      } finally {
        await passthrough.close();
        await flipped.close();
      }
    }
  });

  it('5. the explorer serves the shipped verifier and both hubs; the hubs answer CORS', async () => {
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
    for (const hub of [
      'Stock hub=',
      'Verified hub=',
      '/trusted/stock.txt',
      '/trusted/verified.txt',
    ]) {
      expect(config).toContain(hub);
    }
    for (const name of ['stock', 'verified'] as const) {
      expect(await (await fetch(`${explorerUrl}/trusted/${name}.txt`)).text()).toBe(lists[name]);
    }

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
    for (const hub of [stockHub, verifiedHub]) {
      const read = await fetch(`${hub}/explorer/v1/info`, { headers: origin });
      expect(read.headers.get('access-control-allow-origin')).toBe('*');
      expect(read.headers.get('access-control-expose-headers')).toContain('retry-after');
      const id = (hub === stockHub ? run('stock') : run('verified')).electionId;
      const preflight = await fetch(`${hub}/v1/elections/${id}/batches`, {
        method: 'OPTIONS',
        headers: { ...origin, 'Access-Control-Request-Method': 'POST' },
      });
      expect(preflight.headers.get('access-control-allow-origin')).toBe('*');
      const session = await fetch(`${hub}/v1/wardens/session`, { headers: origin });
      expect(session.headers.get('access-control-allow-origin')).toBeNull();
    }
  });

  it('6. the native wardens-cli gives the verdicts and the tallies the SDK verified', async () => {
    for (const r of [run('stock'), run('verified')]) {
      const sdk = await sdkFor(r.hubUrl, { trustedWardens: r.trusted });
      const wasm = await sdk.verifyElection(r.electionId, { checkBallotProofs: true });
      const native = await runCli(cli, [
        'verify',
        'election',
        '--hub',
        r.hubUrl,
        '--trusted',
        r.trustedFile,
        '--election',
        r.electionId,
        '--proofs',
      ]);
      expect(native.code).toBe(0);
      expect(comparable(native.report)).toEqual(comparable(wasm));
      expect(native.report.tally).toEqual(r.tally);
    }

    const v = run('verified');
    const sdk = await sdkFor(v.hubUrl, { trustedWardens: v.trusted });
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
        v.hubUrl,
        '--trusted',
        v.trustedFile,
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
      hubUrl: r.hubUrl,
      electionId: r.electionId,
      tally: r.tally,
      fieldTally: r.fieldTally,
      revote: { first: r.revote[0].pkgDigest, final: r.revote[1].pkgDigest },
      ballots: r.receipts.length,
    });
    const stock = run('stock');
    const verified = run('verified');
    await writeFile(
      join(out, 'demo.json'),
      JSON.stringify({ stock: entry(stock), verified: entry(verified) }, null, 2)
    );
    const receiptFile = join(out, 'receipt-verified.json');
    await writeFile(receiptFile, JSON.stringify(verified.revote[1]));
    const env = (r: HubRun, extra = '') =>
      [
        `HUB_URL=${r.hubUrl}`,
        `ELECTION_ID=${r.electionId}`,
        `TRUSTED_LIST=${r.trustedFile}`,
        `EXPECTED_TALLY=${r.tally.join(',')}`,
        extra,
      ].join('\n');
    await writeFile(join(out, 'hub-stock.env'), env(stock));
    await writeFile(join(out, 'hub-verified.env'), env(verified, `RECEIPT_FILE=${receiptFile}`));
  });
});
