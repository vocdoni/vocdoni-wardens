import {
  ElectionFailedError,
  HubApiError,
  HubNetworkError,
  InvalidInputError,
  LocalSigner,
  SignerError,
  TrustAnchorError,
  VerificationError,
  WaitTimeoutError,
} from '../../../src';
import type { ElectionStateInfo, PreparedElection } from '../../../src/organizer';
import type { Runtime } from '../../../src/runtime/runtime';
import type { Report } from '../../../src/verifier/types';
import {
  NOW,
  apiError,
  bytesToHex,
  creatingHub,
  electionConfig,
  electionInfo,
  flipped,
  harness,
  hexToBytes,
  keys,
  pendingResult,
  realRuntime,
  stateBytes,
  varint,
  verifiedFixture,
  wardenSet,
  watchedSigner,
  type HubAnswer,
  type HubRequest,
  type HubState,
} from '../../helpers/organizerHub';
import { REAL } from '../../helpers/runtimeEnv';
import { concat, u64le } from '../../helpers/signRequests';

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => {
      throw new Error('expected a rejection');
    },
    (err: unknown) => err
  );

const report = (over: Partial<Report>): Report => ({
  verdict: 'verified',
  hubUrl: 'http://hub.test:8700',
  electionId: '',
  paramsDigest: null,
  manifestHead: null,
  state: 'finished',
  tally: null,
  consistency: null,
  excludedCount: null,
  partials: null,
  countedCount: null,
  checkKind: 'full',
  ballotProofsChecked: false,
  bodiesBoundByFreeze: true,
  warnings: [],
  receipt: null,
  trustSource: 'user',
  trustListSha256: null,
  bytesReceived: 0,
  error: null,
  errorCode: null,
  ...over,
});

describe.skipIf(!REAL)('the organizer after creation, on the real WASM', () => {
  let runtime: Runtime;
  let signer: LocalSigner;
  let cspPublicKey: Uint8Array;
  const set = wardenSet();
  const fixture = REAL ? verifiedFixture() : undefined;
  const fx = () => fixture as NonNullable<typeof fixture>;
  const fxRoute = (suffix = '') => `/v1/elections/${fx().electionId}${suffix}`;

  beforeAll(async () => {
    runtime = realRuntime();
    ({ signer, cspPublicKey } = await keys(runtime));
  });
  afterAll(() => runtime.destroy());

  /** A created election, its create body and the info the hub would serve for it. */
  const created = async (start = NOW) => {
    const hub = creatingHub();
    const h = harness({ runtime, handler: hub.handler, signer, list: set.list });
    const prepared = await h.organizer.prepareElection(
      electionConfig('census', set.committee, cspPublicKey, start)
    );
    await h.organizer.submitElection(prepared);
    const body = hub.state.created?.body as Uint8Array;
    const info = (state: HubState = 'key_ceremony') =>
      electionInfo(body, prepared.census.length, state);
    return { prepared, info, organizer: h.organizer };
  };

  const serving = (routes: Map<string, Uint8Array>) => (req: HubRequest) => {
    const body = routes.get(req.path);
    return body ? { body } : { status: 404, body: apiError('NotFound') };
  };

  describe('closeElection (AC8)', () => {
    it('closes an election this SDK did not create, for its organizer, before the ceremony ends', async () => {
      const { prepared, info } = await created();
      const watched = watchedSigner(signer);
      const h = harness({
        runtime,
        signer: watched.signer,
        handler: req =>
          req.method === 'POST' ? { body: stateBytes('closing') } : { body: info() },
      });
      const state = await h.organizer.closeElection(prepared.electionId);
      expect(state).toEqual({
        electionId: prepared.electionId,
        state: 'closing',
        failure: null,
        trust: 'hub',
      });
      expect(h.hub.requests.map(r => `${r.method} ${r.path.slice(78)}`)).toEqual([
        'GET ',
        'POST /close',
      ]);
      expect(watched.requests[0]).toMatchObject({
        purpose: 'close-election',
        electionId: prepared.electionId,
      });
      expect(watched.requests[0].body).toEqual(
        concat(hexToBytes(prepared.electionId), u64le(BigInt(NOW)))
      );
    });

    it('refuses another key (not_organizer) and a close before start, before signing', async () => {
      const { prepared, info } = await created(NOW + 600);
      const other = await LocalSigner.generate({ runtime });
      const watched = watchedSigner(other);
      const h = harness({ runtime, signer: watched.signer, handler: () => ({ body: info() }) });
      expect(await failure(h.organizer.closeElection(prepared.electionId))).toMatchObject({
        name: 'InvalidInputError',
        reason: 'not_organizer',
      });
      expect(
        await failure(h.organizer.extendTallyDeadline(prepared.electionId, NOW + 7200))
      ).toMatchObject({ reason: 'not_organizer' });

      const mine = watchedSigner(signer);
      h.ctx.signer = () => mine.signer;
      const early = await failure(h.organizer.closeElection(prepared.electionId));
      expect(early).toBeInstanceOf(InvalidInputError);
      expect(early).toMatchObject({ reason: 'before_start' });
      expect(watched.requests.length + mine.requests.length).toBe(0);
      expect(h.hub.posts()).toHaveLength(0);
      await other.destroy();
    });

    it('needs no trusted list, and refuses params the organizer did not sign', async () => {
      const { prepared, info } = await created();
      const forged = info();
      forged[forged.length - 10] ^= 1; // inside the organizer signature
      const h = harness({ runtime, signer, handler: () => ({ body: forged }) });
      const err = await failure(h.organizer.closeElection(prepared.electionId));
      expect(err).toBeInstanceOf(VerificationError);
      expect(err).toMatchObject({ reason: 'organizer_signature' });
    });

    it('after a lost answer it reads the state instead of sending again', async () => {
      const { prepared, info } = await created();
      for (const [after, posts] of [
        ['closing', 1],
        ['ready', 2],
      ] as const) {
        let n = 0;
        const h = harness({
          runtime,
          signer,
          handler: req => {
            if (req.method === 'POST') return ++n === 1 ? 'drop' : { body: stateBytes('closing') };
            return { body: info(n === 0 ? 'ready' : after) };
          },
        });
        await expect(h.organizer.closeElection(prepared.electionId)).resolves.toMatchObject({
          state: 'closing',
        });
        expect(h.hub.posts()).toHaveLength(posts);
      }
    });

    it('uses the params it created: no GET before the close', async () => {
      const hub = creatingHub(req =>
        req.path.endsWith('/close') ? { body: stateBytes('closing') } : undefined
      );
      const h = harness({ runtime, handler: hub.handler, signer, list: set.list });
      const mine = await h.organizer.prepareElection(
        electionConfig('census', set.committee, cspPublicKey)
      );
      await h.organizer.submitElection(mine);
      h.hub.requests.length = 0;
      await expect(h.organizer.closeElection(mine.electionId)).resolves.toMatchObject({
        state: 'closing',
      });
      expect(h.hub.requests.map(r => r.method)).toEqual(['POST']);
    });
  });

  describe('extendTallyDeadline', () => {
    it('signs and POSTs the deadline; the hub states the one it set', async () => {
      const { prepared, info } = await created();
      const watched = watchedSigner(signer);
      const h = harness({
        runtime,
        signer: watched.signer,
        handler: req =>
          req.method === 'POST' ? { body: varint(NOW + 7200) } : { body: info('tallying') },
      });
      await expect(
        h.organizer.extendTallyDeadline(prepared.electionId, new Date((NOW + 7200) * 1000))
      ).resolves.toEqual({ tallyDeadline: NOW + 7200 });
      expect(watched.requests[0]).toMatchObject({ purpose: 'extend-tally-deadline' });
    });

    it('a refusal after a lost answer carries the lost attempt as its cause', async () => {
      const { prepared, info } = await created();
      let n = 0;
      const h = harness({
        runtime,
        signer,
        handler: req => {
          if (req.method !== 'POST') return { body: info('tallying') };
          return ++n === 1 ? 'drop' : { status: 409, body: apiError('InvalidState', 'canary') };
        },
      });
      const err = await failure(h.organizer.extendTallyDeadline(prepared.electionId, NOW + 7200));
      expect(err).toBeInstanceOf(HubApiError);
      expect(err).toMatchObject({ hubCode: 'InvalidState' });
      expect((err as Error).cause).toBeInstanceOf(HubNetworkError);
      expect(h.hub.posts()).toHaveLength(2);
    });

    it('refuses a deadline outside the integer boundary before anything', async () => {
      const h = harness({ runtime, signer, handler: () => 'drop' });
      for (const bad of [-1, 1.5, Number.NaN, 2 ** 64, new Date(Number.NaN)]) {
        expect(
          await failure(h.organizer.extendTallyDeadline('ab'.repeat(32), bad as number))
        ).toMatchObject({ name: 'InvalidInputError', reason: 'integer' });
      }
      expect(h.hub.requests).toHaveLength(0);
    });
  });

  describe('an external signer (AC9) for close and extend', () => {
    it('produces accepted signatures; a wrong one fails before any request', async () => {
      const { prepared, info } = await created();
      const watched = watchedSigner(signer);
      const h = harness({
        runtime,
        signer: watched.signer,
        handler: req => {
          if (req.path.endsWith('/close')) return { body: stateBytes('closing') };
          if (req.path.endsWith('/extend')) return { body: varint(NOW + 7200) };
          return { body: info('closing') };
        },
      });
      await expect(h.organizer.closeElection(prepared.electionId)).resolves.toMatchObject({
        state: 'closing',
      });
      await expect(
        h.organizer.extendTallyDeadline(prepared.electionId, NOW + 7200)
      ).resolves.toEqual({ tallyDeadline: NOW + 7200 });
      expect(watched.requests.map(r => r.purpose)).toEqual([
        'close-election',
        'extend-tally-deadline',
      ]);

      watched.control.after = sig => flipped(sig, 7);
      h.hub.requests.length = 0;
      for (const call of [
        () => h.organizer.closeElection(prepared.electionId),
        () => h.organizer.extendTallyDeadline(prepared.electionId, NOW + 7200),
      ]) {
        const err = await failure(call());
        expect(err).toBeInstanceOf(SignerError);
        expect(err).toMatchObject({ reason: 'bad_signature' });
      }
      expect(h.hub.posts()).toHaveLength(0);
    });
  });

  describe('waitForReady (AC8)', () => {
    it('opens the key set against the trusted list once there is one', async () => {
      let n = 0;
      const h = harness({
        runtime,
        list: fx().trusted,
        handler: req => (++n === 1 ? 'drop' : serving(fx().routes)(req)),
      });
      const ready = await h.organizer.waitForReady(fx().electionId);
      expect(ready.paramsHex).toBe(fx().paramsHex);
      expect(ready.params.electionId).toBe(fx().electionId);
      expect(ready.keySetDigest).toMatch(/^[0-9a-f]{64}$/);
      expect(h.time.state.sleeps).toEqual([1_000]);
      await expect(
        h.organizer.waitForReady(fx().electionId, { expectedParamsHex: fx().paramsHex })
      ).resolves.toEqual(ready);
    });

    it('refuses other params, another trusted list and a failed election', async () => {
      const h = harness({ runtime, list: fx().trusted, handler: serving(fx().routes) });
      const other = Buffer.from(fx().paramsHex, 'hex');
      other[1 + 32 + 32 + 4 + 8 + 8] ^= 1; // `end`
      const err = await failure(
        h.organizer.waitForReady(fx().electionId, { expectedParamsHex: bytesToHex(other) })
      );
      expect(err).toBeInstanceOf(VerificationError);
      expect(err).toMatchObject({ reason: 'params_mismatch' });

      const wrong = harness({ runtime, list: set.list, handler: serving(fx().routes) });
      expect(await failure(wrong.organizer.waitForReady(fx().electionId))).toBeInstanceOf(
        VerificationError
      );

      const { prepared, info } = await created();
      const failed = harness({
        runtime,
        list: set.list,
        handler: () => ({ body: info('ceremony_timeout') }),
      });
      const ended = await failure(failed.organizer.waitForReady(prepared.electionId));
      expect(ended).toBeInstanceOf(ElectionFailedError);
      expect(ended).toMatchObject({ failure: 'ceremony_timeout' });
    });

    it('times out while the ceremony runs', async () => {
      const { prepared, info } = await created();
      const h = harness({ runtime, list: set.list, handler: () => ({ body: info() }) });
      const err = await failure(
        h.organizer.waitForReady(prepared.electionId, { timeoutMs: 2_500, pollIntervalMs: 1_000 })
      );
      expect(err).toBeInstanceOf(WaitTimeoutError);
      expect(err).toMatchObject({ what: 'key set', waitedMs: 2_500 });
      expect(h.time.state.sleeps).toEqual([1_000, 1_000, 500]);
    });
  });

  describe('watchElection', () => {
    it('yields each state once and ends at a terminal one', async () => {
      const { prepared, info } = await created();
      const answers: HubAnswer[] = [
        { body: info('key_ceremony') },
        { body: info('key_ceremony') },
        'drop',
        ...(['ready', 'closing', 'tallying', 'finished'] as const).map(st => ({ body: info(st) })),
      ];
      let n = 0;
      const h = harness({ runtime, handler: () => answers[Math.min(n++, answers.length - 1)] });
      const seen: ElectionStateInfo[] = [];
      for await (const s of h.organizer.watchElection(prepared.electionId)) seen.push(s);
      expect(seen.map(s => s.state)).toEqual([
        'key_ceremony',
        'ready',
        'closing',
        'tallying',
        'finished',
      ]);
      expect(seen.every(s => s.trust === 'hub' && s.electionId === prepared.electionId)).toBe(true);
    });

    it('ends with a timeout or an abort', async () => {
      const { prepared, info } = await created();
      const h = harness({ runtime, handler: () => ({ body: info() }) });
      const seen: string[] = [];
      const err = await failure(
        (async () => {
          for await (const s of h.organizer.watchElection(prepared.electionId, {
            timeoutMs: 3_000,
          }))
            seen.push(s.state);
        })()
      );
      expect(err).toBeInstanceOf(WaitTimeoutError);
      expect(seen).toEqual(['key_ceremony']);

      const controller = new AbortController();
      const reason = new Error('stop watching');
      const aborted = await failure(
        (async () => {
          const watch = h.organizer.watchElection(prepared.electionId, {
            signal: controller.signal,
          });
          await watch.next();
          controller.abort(reason);
          await watch.next();
        })()
      );
      expect(aborted).toBe(reason);
      expect(h.hub.pending()).toBe(0);
    });
  });

  describe('waitForResult', () => {
    const resultHub = (pending = 1) => {
      let n = 0;
      return (req: HubRequest): HubAnswer =>
        req.path.endsWith('/result') && n++ < pending
          ? { body: pendingResult('tallying') }
          : serving(fx().routes)(req);
    };

    it("polls until terminal; the tally is the hub's, the field sums use the authenticated policy", async () => {
      const h = harness({ runtime, list: fx().trusted, handler: resultHub() });
      const r = await h.organizer.waitForResult(fx().electionId);
      expect(r).toMatchObject({
        electionId: fx().electionId,
        state: 'finished',
        failure: null,
        tally: fx().tally.map(v => BigInt(v)),
        trust: 'hub',
        report: null,
      });
      expect(h.time.state.sleeps).toEqual([2_000]);
      // The field sums pack back into the published lanes (Packing::decode_tally).
      const packing = await h.work.operation(async lease => {
        const trusted = await lease.call('trusted_parse', [fx().trusted]);
        const ks = await lease.call('keyset_open', [
          fx().routes.get(fxRoute()) as Uint8Array,
          fx().electionId,
          trusted,
          false,
          false,
          null,
          null,
        ]);
        const policy = await lease.call('policy_open', [
          fx().routes.get(fxRoute('/policy')) as Uint8Array,
          ks,
        ]);
        return (
          JSON.parse(await lease.call('Policy.describe', [policy])) as {
            packing: { bits: number; slots: number };
          }
        ).packing;
      });
      const fields = r.fieldTally as bigint[];
      expect(fields.length).toBeGreaterThan(0);
      const lanes = (r.tally as bigint[]).map((_, lane) =>
        fields
          .slice(lane * packing.slots, (lane + 1) * packing.slots)
          .reduce((acc, f, slot) => acc + (f << BigInt(slot * packing.bits)), 0n)
      );
      expect(lanes).toEqual(r.tally);
    });

    it('without a list: the hub tally only; verify needs a list unless selfConsistency', async () => {
      const h = harness({ runtime, handler: resultHub(0) });
      await expect(h.organizer.waitForResult(fx().electionId)).resolves.toMatchObject({
        fieldTally: null,
        trust: 'hub',
      });
      const err = await failure(h.organizer.waitForResult(fx().electionId, { verify: true }));
      expect(err).toBeInstanceOf(TrustAnchorError);
      expect(err).toMatchObject({ reason: 'missing' });
      expect(h.verifyCalls).toHaveLength(0);
    });

    it("is 'verified' only for a verified report whose tally is the published one", async () => {
      const cases: [Partial<Report>, 'hub' | 'verified'][] = [
        [{ tally: fx().tally }, 'verified'],
        [{ tally: ['14'] }, 'hub'],
        [{ verdict: 'refuted', tally: fx().tally }, 'hub'],
        [{ tally: null }, 'hub'],
        // A self-consistency check is never a verification, whatever it found.
        [{ tally: fx().tally, trustSource: 'hub' }, 'hub'],
      ];
      for (const [over, trust] of cases) {
        const h = harness({
          runtime,
          list: fx().trusted,
          handler: resultHub(0),
          report: report({ electionId: fx().electionId, ...over }),
        });
        const r = await h.organizer.waitForResult(fx().electionId, {
          verify: { checkBallotProofs: true },
        });
        expect(r.trust, JSON.stringify(over)).toBe(trust);
        expect(r.report).toMatchObject(over);
        expect(h.verifyCalls).toEqual([
          { id: fx().electionId, options: { checkBallotProofs: true, signal: undefined } },
        ]);
      }
    });

    it('times out while the tally runs', async () => {
      const h = harness({ runtime, handler: () => ({ body: pendingResult('tallying') }) });
      const err = await failure(h.organizer.waitForResult(fx().electionId, { timeoutMs: 5_000 }));
      expect(err).toMatchObject({ name: 'WaitTimeoutError', what: 'election result' });
    });
  });

  describe('the trust table rows of the organizer (§3, AC5)', () => {
    const MALFORMED = 'not a list\n';
    type Outcome = string;

    const outcome = async (run: () => Promise<unknown>): Promise<Outcome> => {
      try {
        await run();
        return 'runs';
      } catch (err) {
        if (err instanceof TrustAnchorError) return `TrustAnchorError ${err.reason}`;
        return (err as Error).name;
      }
    };

    it('anchor calls need a list; close, extend and watch run without one', async () => {
      const { prepared, info } = await created();
      const lists: Record<string, string | undefined> = {
        missing: undefined,
        malformed: MALFORMED,
        wrong: wardenSet().list,
        valid: set.list,
      };
      const rows: Record<string, Record<string, Outcome>> = {};
      for (const [name, list] of Object.entries(lists)) {
        const hub = creatingHub(req =>
          req.path === `/v1/elections/${prepared.electionId}`
            ? { body: info() }
            : req.path.endsWith('/close')
              ? { body: stateBytes('closing') }
              : req.path.endsWith('/extend')
                ? { body: varint(NOW + 7200) }
                : req.path.endsWith('/result')
                  ? { body: pendingResult('tallying') }
                  : undefined
        );
        const h = harness({ runtime, handler: hub.handler, signer, list });
        const config = electionConfig('census', set.committee, cspPublicKey);
        const draft = { ...prepared } as PreparedElection;
        rows[name] = {
          prepareElection: await outcome(() => h.organizer.prepareElection(config)),
          submitElection: await outcome(() => h.organizer.submitElection(draft)),
          createElection: await outcome(() => h.organizer.createElection(config)),
          waitForReady: await outcome(() =>
            h.organizer.waitForReady(prepared.electionId, { timeoutMs: 0 })
          ),
          closeElection: await outcome(() => h.organizer.closeElection(prepared.electionId)),
          extendTallyDeadline: await outcome(() =>
            h.organizer.extendTallyDeadline(prepared.electionId, NOW + 7200)
          ),
          watchElection: await outcome(() => h.organizer.watchElection(prepared.electionId).next()),
          waitForResult: await outcome(() =>
            h.organizer.waitForResult(prepared.electionId, { timeoutMs: 0 })
          ),
          'waitForResult verify': await outcome(() =>
            h.organizer.waitForResult(prepared.electionId, { timeoutMs: 0, verify: true })
          ),
        };
        if (name === 'missing')
          expect(
            h.hub.requests.filter(r => r.method === 'POST' && r.path === '/v1/elections')
          ).toHaveLength(0);
      }
      const anchor = (missing: string, malformed: string, wrong: string, valid: string) => ({
        missing,
        malformed,
        wrong,
        valid,
      });
      const byCall = (call: string) =>
        anchor(rows.missing[call], rows.malformed[call], rows.wrong[call], rows.valid[call]);
      const TM = 'TrustAnchorError missing';
      const TF = 'TrustAnchorError malformed';
      expect(byCall('prepareElection')).toEqual(anchor(TM, TF, 'InvalidInputError', 'runs'));
      expect(byCall('submitElection')).toEqual(anchor(TM, TF, 'InvalidInputError', 'runs'));
      expect(byCall('createElection')).toEqual(anchor(TM, TF, 'InvalidInputError', 'runs'));
      // The ceremony runs on: the wait gives up, with a list of any kind.
      expect(byCall('waitForReady')).toEqual(
        anchor(TM, 'WaitTimeoutError', 'WaitTimeoutError', 'WaitTimeoutError')
      );
      const runs = anchor('runs', 'runs', 'runs', 'runs');
      expect(byCall('closeElection')).toEqual(runs);
      expect(byCall('extendTallyDeadline')).toEqual(runs);
      expect(byCall('watchElection')).toEqual(runs);
      const timeout = anchor(
        'WaitTimeoutError',
        'WaitTimeoutError',
        'WaitTimeoutError',
        'WaitTimeoutError'
      );
      expect(byCall('waitForResult')).toEqual(timeout);
      expect(byCall('waitForResult verify')).toEqual({ ...timeout, missing: TM });
    });
  });

  it('never logs hub detail text', async () => {
    const { prepared, info } = await created();
    const h = harness({
      runtime,
      signer,
      handler: req =>
        req.method === 'POST'
          ? { status: 409, body: apiError('InvalidState', 'canary-hub-detail') }
          : { body: info() },
    });
    const err = await failure(h.organizer.closeElection(prepared.electionId));
    expect(err).toMatchObject({ detail: 'canary-hub-detail' });
    expect((err as Error).message).not.toContain('canary');
    expect(h.log.text()).not.toContain('canary');
  });
});
