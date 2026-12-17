import {
  ElectionSubmissionError,
  HubApiError,
  InvalidInputError,
  LocalSigner,
  SignerError,
  VerificationError,
  WaitTimeoutError,
  type WardensSigner,
} from '../../../src';
import {
  parsePreparedElection,
  serializePreparedElection,
  type CreateStage,
  type PreparedElection,
} from '../../../src/organizer';
import type { Runtime } from '../../../src/runtime/runtime';
import {
  MODE,
  SHAPES,
  apiError,
  bytesToHex,
  creatingHub,
  electionConfig,
  electionInfo,
  flipped,
  harness,
  keys,
  mutate,
  realRuntime,
  redundantPaths,
  wardenId,
  wardenSet,
  watchedSigner,
  type Harness,
  type HubAnswer,
  type HubRequest,
} from '../../helpers/organizerHub';
import { REAL } from '../../helpers/runtimeEnv';

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => {
      throw new Error('expected a rejection');
    },
    (err: unknown) => err
  );

describe.skipIf(!REAL)('createElection on the real WASM', () => {
  let runtime: Runtime;
  let signer: LocalSigner;
  let cspPublicKey: Uint8Array;
  const set = wardenSet();

  beforeAll(async () => {
    runtime = realRuntime();
    ({ signer, cspPublicKey } = await keys(runtime));
  });
  afterAll(() => runtime.destroy());

  const setup = (
    script?: (req: HubRequest) => HubAnswer | undefined,
    over: { signer?: WardensSigner; list?: string; attempts?: number } = {}
  ) => {
    const hub = creatingHub(script);
    const h = harness({
      runtime,
      handler: hub.handler,
      signer: over.signer ?? signer,
      list: over.list ?? set.list,
      attempts: over.attempts,
    });
    return { hub, h };
  };
  const config = (shape: (typeof SHAPES)[number] = 'stock census') =>
    electionConfig(shape, set.committee, cspPublicKey);
  const draft = async (h: Harness, shape: (typeof SHAPES)[number]) => {
    const prepared = await h.organizer.prepareElection(config(shape));
    h.hub.requests.length = 0;
    return prepared;
  };

  it.each(SHAPES)('creates a %s election: snapshot, sign, POST', async shape => {
    const { hub, h } = setup();
    const events: string[] = [];
    const prepared = await draft(h, shape);
    expect(prepared.electionId).toBe(prepared.params.electionId);
    expect(prepared.policy !== null).toBe(shape.startsWith('verified'));
    if (shape.endsWith('csp')) expect([...prepared.census]).toEqual([0]);

    const created = await h.organizer.submitElection(prepared, {
      installPolicy: async p => {
        events.push('install');
        await hub.installPolicy(p);
      },
      onProgress: stage => events.push(stage),
    });
    expect(created).toEqual({
      electionId: prepared.electionId,
      params: prepared.params,
      paramsHex: prepared.paramsHex,
      state: 'key_ceremony',
    });
    expect(h.hub.posts()).toHaveLength(1);
    const verified = shape.startsWith('verified');
    expect(events).toEqual(
      verified
        ? ['policy-install', 'install', 'policy-wait', 'warden-delay', 'signing', 'submitting']
        : ['signing', 'submitting']
    );
    expect(h.time.state.sleeps).toEqual(verified ? [10_000] : []);
  });

  it('takes the default committee from the hub: connected trusted wardens, ascending, first nu', async () => {
    const { hub, h } = setup();
    const stranger = { pk: new Uint8Array(32).fill(9), name: 'stranger', connected: true };
    hub.state.wardens = [...set.wardens.map((w, i) => ({ ...w, connected: i !== 1 })), stranger];
    const prepared = await h.organizer.prepareElection(
      electionConfig('stock census', undefined, cspPublicKey)
    );
    const expected = set.wardens
      .filter((_, i) => i !== 1)
      .map(w => bytesToHex(wardenId(w.pk)))
      .sort()
      .slice(0, 3);
    expect(prepared.params.committee).toEqual(expected);
    expect(h.hub.requests.map(r => `${r.method} ${r.path}`)).toEqual(['GET /v1/wardens']);
  });

  it('installs the policy, polls until the hub serves the same bytes, waits, then POSTs', async () => {
    const events: string[] = [];
    let polls = 0;
    const { hub, h } = setup(req => {
      events.push(`${req.method} ${req.path.split('/').pop()}`);
      if (req.path.endsWith('/policy') && ++polls < 3)
        return { status: 404, body: apiError('NotFound') };
      return undefined;
    });
    const watched = watchedSigner(signer, events);
    h.ctx.signer = () => watched.signer;
    const prepared = await draft(h, 'verified census');
    events.length = 0;
    const sleep = h.ctx.sleep;
    h.ctx.sleep = (ms, signal) => {
      events.push(`sleep ${ms}`);
      return sleep?.(ms, signal) ?? Promise.resolve();
    };
    await h.organizer.submitElection(prepared, {
      installPolicy: async p => {
        events.push('install');
        expect(p.fileName).toBe(`${prepared.electionId}.policy`);
        expect(p.bytes).toEqual(prepared.policy?.bytes);
        p.bytes[0] ^= 1; // the hook's copy: the snapshot keeps its own
        await hub.installPolicy({ ...p, bytes: prepared.policy?.bytes as Uint8Array });
      },
    });
    expect(events).toEqual([
      'install',
      'GET policy',
      'sleep 1000',
      'GET policy',
      'sleep 1000',
      'GET policy',
      'sleep 10000',
      'sign:create-election',
      'POST elections',
    ]);
  });

  it('refuses a served policy of other bytes at once, before the signer', async () => {
    const watched = watchedSigner(signer);
    const { hub, h } = setup(undefined, { signer: watched.signer });
    const prepared = await draft(h, 'verified census');
    const bytes = prepared.policy?.bytes as Uint8Array;
    const err = await failure(
      h.organizer.submitElection(prepared, {
        installPolicy: p => hub.installPolicy({ ...p, bytes: flipped(bytes) }),
      })
    );
    expect(err).toBeInstanceOf(VerificationError);
    expect(err).toMatchObject({ reason: 'policy_mismatch' });
    expect(h.hub.requests.map(r => r.path.split('/').pop())).toEqual(['policy']);
    expect(watched.requests).toHaveLength(0);
  });

  it('gives up on a policy the hub never serves', async () => {
    const watched = watchedSigner(signer);
    const { h } = setup(undefined, { signer: watched.signer });
    const prepared = await draft(h, 'verified census');
    const err = await failure(h.organizer.submitElection(prepared, { policyTimeoutMs: 3_500 }));
    expect(err).toBeInstanceOf(WaitTimeoutError);
    expect(err).toMatchObject({ what: 'policy', waitedMs: 3_500 });
    expect(h.hub.posts()).toHaveLength(0);
    expect(watched.requests).toHaveLength(0);
  });

  describe('the snapshot', () => {
    it('refuses each redundant field of a saved draft, alone, before the hook and the signer', async () => {
      const watched = watchedSigner(signer);
      const { h } = setup(undefined, { signer: watched.signer });
      const prepared = await draft(h, 'verified census');
      const paths = redundantPaths(prepared);
      expect(paths.length).toBeGreaterThanOrEqual(20);
      let hooks = 0;
      for (const path of paths) {
        const err = await failure(
          h.organizer.submitElection(mutate(prepared, path), {
            installPolicy: () => {
              hooks++;
              return Promise.resolve();
            },
          })
        );
        expect(err, path).toBeInstanceOf(InvalidInputError);
        expect((err as InvalidInputError).reason, path).toBe('prepared_mismatch');
        // A changed discriminant breaks the shape; the WASM names the shape error instead.
        if (!path.endsWith('.type')) expect((err as Error).message, path).toBe(path);
      }
      expect(hooks).toBe(0);
      expect(watched.requests).toHaveLength(0);
      expect(h.hub.requests).toHaveLength(0);
    });

    it('refuses changed authoritative bytes and another organizer', async () => {
      const watched = watchedSigner(signer);
      const { h } = setup(undefined, { signer: watched.signer });
      const prepared = await draft(h, 'verified census');
      const policy = prepared.policy as NonNullable<PreparedElection['policy']>;
      const cases: [string, PreparedElection, string][] = [
        ['census', { ...prepared, census: flipped(prepared.census) }, 'census'],
        ['policy', { ...prepared, policy: { ...policy, bytes: flipped(policy.bytes) } }, 'policy'],
        ['no policy', { ...prepared, policy: null }, 'policy'],
        ['census type', { ...prepared, census: [0] as unknown as Uint8Array }, 'prepared'],
      ];
      for (const [what, bad, reason] of cases) {
        const err = await failure(h.organizer.submitElection(bad));
        expect(err, what).toBeInstanceOf(InvalidInputError);
        expect((err as InvalidInputError).reason, what).toBe(reason);
      }
      const other = await LocalSigner.generate({ runtime });
      h.ctx.signer = () => other;
      expect(await failure(h.organizer.submitElection(prepared))).toMatchObject({
        reason: 'not_organizer',
      });
      expect(watched.requests).toHaveLength(0);
      expect(h.hub.requests).toHaveLength(0);
      await other.destroy();
    });

    it.each(['stock csp', 'verified csp'] as const)(
      'accepts a saved %s draft with its empty census',
      async shape => {
        const { hub, h } = setup();
        const prepared = await draft(h, shape);
        const saved = await parsePreparedElection(serializePreparedElection(prepared), {
          runtime,
        });
        expect(saved).toEqual(prepared);
        await expect(
          h.organizer.submitElection(saved, { installPolicy: hub.installPolicy })
        ).resolves.toMatchObject({ electionId: prepared.electionId });
      }
    );
  });

  describe('a lost answer', () => {
    it('ElectionExists after a resend is a success when the hub holds these params', async () => {
      let posts = 0;
      const { hub, h } = setup(req => {
        if (req.method !== 'POST') return undefined;
        posts++;
        if (posts === 1) {
          hub.state.created = { body: req.body, id: bytesToHex(req.body.subarray(1, 33)) };
          return 'drop';
        }
        return { status: 409, body: apiError('ElectionExists', 'canary-detail') };
      });
      const prepared = await draft(h, 'stock census');
      hub.state.censusLength = prepared.census.length;
      hub.state.electionState = 'ready';
      const created = await h.organizer.submitElection(prepared);
      expect(created).toMatchObject({ electionId: prepared.electionId, state: 'ready' });
      expect(h.hub.requests.map(r => r.method)).toEqual(['POST', 'POST', 'GET']);
      expect(h.time.state.sleeps).toEqual([250]);
      expect(h.log.text()).not.toContain('canary-detail');
    });

    it('ElectionExists after a resend with other params is not a success', async () => {
      // Params of the same id (same key and nonce) with another `end`, signed by the organizer.
      const { h } = setup();
      const prepared = await draft(h, 'stock census');
      const params = Uint8Array.from(Buffer.from(prepared.paramsHex, 'hex'));
      params[1 + 32 + 32 + 4 + 8 + 8] ^= 1;
      const otherBody = await h.work.operation(async lease => {
        const signing = JSON.parse(await lease.call('election_create_signing', [params])) as {
          tag: string;
          body: string;
          message: string;
        };
        const sig = await signer.sign({
          purpose: 'create-election',
          electionId: prepared.electionId,
          tag: signing.tag,
          body: Buffer.from(signing.body, 'hex'),
          message: Buffer.from(signing.message, 'hex'),
        });
        const trusted = await lease.call('trusted_parse', [set.list]);
        return lease.call('election_create_request', [
          params,
          prepared.census,
          sig,
          trusted,
          BigInt(Math.floor(Date.now() / 1000)),
        ]);
      });
      let posts = 0;
      const h2 = harness({
        runtime,
        signer,
        list: set.list,
        handler: req => {
          if (req.method === 'POST') {
            return ++posts === 1 ? 'drop' : { status: 409, body: apiError('ElectionExists') };
          }
          return { body: electionInfo(otherBody, prepared.census.length) };
        },
      });
      const err = await failure(h2.organizer.submitElection(prepared));
      expect(err).toBeInstanceOf(ElectionSubmissionError);
      expect(err).toMatchObject({
        electionId: prepared.electionId,
        paramsHex: prepared.paramsHex,
        outcome: 'not_submitted',
        cause: { reason: 'params_mismatch' },
      });
    });

    it('ElectionExists on the first POST is thrown, not reconciled', async () => {
      const { h } = setup(req =>
        req.method === 'POST' ? { status: 409, body: apiError('ElectionExists') } : undefined
      );
      const prepared = await draft(h, 'stock census');
      const err = await failure(h.organizer.submitElection(prepared));
      expect(err).toMatchObject({ name: 'ElectionSubmissionError', outcome: 'not_submitted' });
      expect((err as ElectionSubmissionError).cause).toBeInstanceOf(HubApiError);
      expect(h.hub.requests.map(r => r.method)).toEqual(['POST']);
    });

    it('a refusal is not_submitted and is not retried', async () => {
      const { h } = setup(req =>
        req.method === 'POST' ? { status: 422, body: apiError('InvalidParams') } : undefined
      );
      const prepared = await draft(h, 'stock census');
      const err = await failure(h.organizer.submitElection(prepared));
      expect(err).toMatchObject({ outcome: 'not_submitted', retryable: false });
      expect(h.hub.posts()).toHaveLength(1);
    });

    it('AC7: every answer dropped: the id came before the POST, the error says unknown', async () => {
      const events: string[] = [];
      const { h } = setup(req => {
        events.push(req.method);
        return req.method === 'POST' ? 'drop' : undefined;
      });
      let early: { electionId: string; paramsHex: string } | undefined;
      const err = await failure(
        h.organizer.createElection(config(), {
          onPrepared: p => {
            events.push('onPrepared');
            early = { electionId: p.electionId, paramsHex: p.paramsHex };
          },
        })
      );
      expect(err).toBeInstanceOf(ElectionSubmissionError);
      expect(err).toMatchObject({ ...early, outcome: 'unknown', retryable: true });
      expect(events[0]).toBe('onPrepared');
      // Rust's schedule: 16 tries at most, but 60 s of waits end it after the 12th.
      expect(h.hub.posts()).toHaveLength(12);
      expect(h.time.state.sleeps.reduce((a, b) => a + b, 0)).toBe(60_000);
    });

    it('a busy hub is retried; every try busy is not_submitted', async () => {
      const { h } = setup(
        req =>
          req.method === 'POST'
            ? { status: 503, body: apiError('Busy'), headers: { 'retry-after': '2' } }
            : undefined,
        { attempts: 3 }
      );
      const prepared = await draft(h, 'stock census');
      const err = await failure(h.organizer.submitElection(prepared));
      expect(err).toMatchObject({ outcome: 'not_submitted', retryable: true });
      expect(h.time.state.sleeps).toEqual([2_000, 2_000]);
    });
  });

  describe('cancellation (AC10)', () => {
    type Stage =
      | 'wardens'
      | 'onPrepared'
      | 'install'
      | 'policy-wait'
      | 'warden-delay'
      | 'signing'
      | 'post'
      | 'retry-wait'
      | 'busy-wait';
    const STAGES: Stage[] = [
      'wardens',
      'onPrepared',
      'install',
      'policy-wait',
      'warden-delay',
      'signing',
      'post',
      'retry-wait',
      'busy-wait',
    ];

    it.each(STAGES)('an abort during %s leaves nothing pending', async stage => {
      const controller = new AbortController();
      const reason = new Error(`stop at ${stage}`);
      let reached = false;
      const arrive = () => {
        reached = true;
        setTimeout(() => controller.abort(reason), 5);
      };
      let posts = 0;
      const { hub, h } = setup(req => {
        if (stage === 'wardens' && req.path === '/v1/wardens') {
          arrive();
          return 'hang';
        }
        if (stage === 'policy-wait' && req.path.endsWith('/policy')) {
          arrive();
          return 'hang';
        }
        if (req.method === 'POST') {
          posts++;
          if (stage === 'post') {
            arrive();
            return 'hang';
          }
          if (stage === 'retry-wait') return 'drop';
          if (stage === 'busy-wait') return { status: 503, body: apiError('Busy') };
        }
        return undefined;
      });
      hub.state.wardens = set.wardens;
      const watched = watchedSigner(signer);
      if (stage === 'signing') {
        watched.control.before = () => {
          arrive();
          return new Promise(() => undefined);
        };
      }
      h.ctx.signer = () => watched.signer;
      h.time.state.hold = ms =>
        (stage === 'warden-delay' && ms === 10_000) ||
        (['retry-wait', 'busy-wait'].includes(stage) && ms === 250)
          ? (arrive(), true)
          : false;
      const shape = stage === 'wardens' ? undefined : set.committee;
      const err = await failure(
        h.organizer.createElection(electionConfig('verified census', shape, cspPublicKey), {
          signal: controller.signal,
          onPrepared: () => {
            if (stage === 'onPrepared') {
              arrive();
              return new Promise(() => undefined);
            }
          },
          installPolicy: p => {
            if (stage === 'install') {
              arrive();
              return new Promise(() => undefined);
            }
            return hub.installPolicy(p);
          },
        })
      );
      expect(reached).toBe(true);
      if (['post', 'retry-wait', 'busy-wait'].includes(stage)) {
        expect(err).toBeInstanceOf(ElectionSubmissionError);
        expect(err).toMatchObject({ outcome: 'unknown', cause: reason });
      } else {
        expect(err).toBe(reason);
        expect(posts).toBe(0);
      }
      expect(h.hub.pending()).toBe(0);
    });
  });

  describe('an external signer (AC9)', () => {
    it('produces an accepted create signature', async () => {
      const watched = watchedSigner(signer);
      const { h } = setup(undefined, { signer: watched.signer });
      const prepared = await draft(h, 'stock census');
      await expect(h.organizer.submitElection(prepared)).resolves.toMatchObject({
        state: 'key_ceremony',
      });
      expect(watched.requests).toHaveLength(1);
      expect(watched.requests[0]).toMatchObject({
        purpose: 'create-election',
        electionId: prepared.electionId,
        tag: 'organizer-request/create',
      });
      expect(bytesToHex(watched.requests[0].body)).toBe(prepared.paramsHex);
    });

    it('a wrong signature fails with SignerError before any request', async () => {
      const watched = watchedSigner(signer);
      watched.control.after = sig => flipped(sig, 100);
      const { h } = setup(undefined, { signer: watched.signer });
      const prepared = await draft(h, 'stock census');
      const err = await failure(h.organizer.submitElection(prepared));
      expect(err).toBeInstanceOf(SignerError);
      expect(err).toMatchObject({ reason: 'bad_signature' });
      expect(h.hub.requests).toHaveLength(0);
    });

    it('a refusal by the signer is SignerError rejected; no signer is SignerError missing', async () => {
      const refusing: WardensSigner = {
        algorithm: 'ML-DSA-65',
        getPublicKey: () => signer.getPublicKey(),
        sign: () => Promise.reject(new Error('the user said no')),
      };
      const { h } = setup(undefined, { signer: refusing });
      const prepared = await draft(h, 'stock census');
      expect(await failure(h.organizer.submitElection(prepared))).toMatchObject({
        name: 'SignerError',
        reason: 'rejected',
      });
      h.ctx.signer = () => undefined;
      for (const call of [
        () => h.organizer.prepareElection(config()),
        () => h.organizer.submitElection(prepared),
      ]) {
        expect(await failure(call())).toMatchObject({ name: 'SignerError', reason: 'missing' });
      }
      expect(h.hub.requests).toHaveLength(0);
    });
  });

  describe('a saved draft', () => {
    it('round-trips; parse is strict and checks the id against the params in WASM', async () => {
      const { h } = setup();
      const prepared = await draft(h, 'verified census');
      const json = serializePreparedElection(prepared);
      await expect(parsePreparedElection(json, { runtime })).resolves.toEqual(prepared);
      type Saved = Record<string, unknown> & {
        params: Record<string, unknown>;
        policy: Record<string, unknown>;
        paramsHex: string;
      };
      const o = JSON.parse(json) as Saved;
      const otherId = (x: Saved) =>
        `${x.paramsHex.slice(0, 2)}${'ab'.repeat(32)}${x.paramsHex.slice(66)}`;
      const edits: [string, (x: Saved) => void, string][] = [
        ['an extra key', x => void (x.extra = {}), 'prepared'],
        ['a missing key', x => void delete x.census, 'prepared'],
        ['an extra policy key', x => void (x.policy.more = 1), 'prepared'],
        ['uppercase hex', x => void (x.census = 'AB'), 'prepared'],
        ['a number for a u64', x => void (x.params.end = 1), 'prepared'],
        ['a u64 above 2^64 - 1', x => void (x.params.end = '18446744073709551616'), 'prepared'],
        ['another election id', x => void (x.electionId = 'ab'.repeat(32)), 'prepared_mismatch'],
        ['params bytes of another election', x => void (x.paramsHex = otherId(x)), 'params'],
      ];
      for (const [what, edit, reason] of edits) {
        const copy = structuredClone(o);
        edit(copy);
        const err = await failure(parsePreparedElection(JSON.stringify(copy), { runtime }));
        expect(err, what).toBeInstanceOf(InvalidInputError);
        expect((err as InvalidInputError).reason, what).toBe(reason);
      }
      expect(await failure(parsePreparedElection('{', { runtime }))).toMatchObject({
        reason: 'prepared',
      });
    });
  });

  describe('the integer boundary (AC4)', () => {
    it('refuses bad integers before the WASM, the signer and fetch', async () => {
      const watched = watchedSigner(signer);
      let keyReads = 0;
      const counting: WardensSigner = {
        ...watched.signer,
        getPublicKey: () => {
          keyReads++;
          return watched.signer.getPublicKey();
        },
      };
      const { h } = setup(undefined, { signer: counting });
      const base = config('verified census');
      const bad = [-(2n ** 64n), 2n ** 64n, 2n ** 64n + 1n, 2 ** 53, 1.5, Number.NaN, Infinity];
      const cases = [
        ...bad.map(v => ({ ...base, end: v as number })),
        ...bad.map(v => ({
          ...base,
          ballot: { type: 'stock' as const, numFields: 2, maxValue: v },
        })),
        ...bad.map(v => ({
          ...base,
          ballot: {
            type: 'verified' as const,
            mode: { ...MODE, maxValueSum: v as bigint },
            maxWeight: 4n,
          },
        })),
        { ...base, nu: 256 },
        { ...base, start: new Date(Number.NaN) },
        { ...base, eligibility: { type: 'csp' as const, cspPublicKey, maxVoters: 2 ** 32 } },
        {
          ...base,
          eligibility: {
            type: 'census' as const,
            voters: [{ voterId: 'ab'.repeat(32), weight: -1 }],
          },
        },
      ];
      for (const c of cases) {
        const err = await failure(h.organizer.prepareElection(c));
        expect(err).toMatchObject({ name: 'InvalidInputError', reason: 'integer' });
      }
      expect(keyReads + watched.requests.length + h.hub.requests.length).toBe(0);
      const work = vi.spyOn(h.work, 'operation');
      await failure(h.organizer.prepareElection({ ...base, quorumQ: -1 }));
      expect(work).not.toHaveBeenCalled();
    });
  });

  it('progress callbacks that throw are logged and ignored', async () => {
    const { h } = setup();
    const prepared = await draft(h, 'stock census');
    const seen: CreateStage[] = [];
    await h.organizer.submitElection(prepared, {
      onProgress: stage => {
        seen.push(stage);
        throw new Error('ui bug');
      },
    });
    expect(seen).toEqual(['signing', 'submitting']);
    expect(h.log.lines.filter(l => l.message.includes('onProgress'))).toHaveLength(2);
  });
});
