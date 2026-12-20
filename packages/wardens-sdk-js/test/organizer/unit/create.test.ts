import {
  ElectionSubmissionError,
  HubApiError,
  InvalidInputError,
  LocalSigner,
  SignerError,
  PROTOCOL_VERSIONS,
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
  policyOfBody,
  realRuntime,
  redundantPaths,
  varint,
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
  const config = (shape: (typeof SHAPES)[number] = 'census') =>
    electionConfig(shape, set.committee, cspPublicKey);
  const draft = async (h: Harness, shape: (typeof SHAPES)[number]) => {
    const prepared = await h.organizer.prepareElection(config(shape));
    h.hub.requests.length = 0;
    return prepared;
  };

  it.each(SHAPES)('creates a %s election: snapshot, sign, POST with the policy', async shape => {
    const { hub, h } = setup();
    const events: string[] = [];
    const prepared = await draft(h, shape);
    expect(prepared.electionId).toBe(prepared.params.electionId);
    // Bit 1, verified, is always set.
    expect(prepared.params.flags & 2).toBe(2);
    expect(prepared.policy.bytes.length).toBeGreaterThan(0);
    if (shape === 'csp') expect([...prepared.census]).toEqual([0]);

    const created = await h.organizer.submitElection(prepared, {
      onProgress: stage => events.push(stage),
    });
    expect(created).toEqual({
      electionId: prepared.electionId,
      params: prepared.params,
      paramsHex: prepared.paramsHex,
      state: 'key_ceremony',
    });
    const [post] = h.hub.posts();
    expect(h.hub.posts()).toHaveLength(1);
    expect(h.hub.requests).toHaveLength(1);
    // The policy travels last in CreateElection, under the protocol header.
    expect(policyOfBody(post.body)).toEqual(prepared.policy.bytes);
    expect(post.headers.get('wardens-protocol')).toBe(String(PROTOCOL_VERSIONS.protocol));
    expect(hub.state.policies.get(prepared.electionId)).toEqual(prepared.policy.bytes);
    expect(events).toEqual(['signing', 'submitting']);
    expect(h.time.state.sleeps).toEqual([]);
  });

  it('takes the default committee from the hub: connected trusted wardens, ascending, first nu', async () => {
    const { hub, h } = setup();
    const stranger = { pk: new Uint8Array(32).fill(9), name: 'stranger', connected: true };
    hub.state.wardens = [...set.wardens.map((w, i) => ({ ...w, connected: i !== 1 })), stranger];
    const prepared = await h.organizer.prepareElection(
      electionConfig('census', undefined, cspPublicKey)
    );
    const expected = set.wardens
      .filter((_, i) => i !== 1)
      .map(w => bytesToHex(wardenId(w.pk)))
      .sort()
      .slice(0, 3);
    expect(prepared.params.committee).toEqual(expected);
    expect(h.hub.requests.map(r => `${r.method} ${r.path}`)).toEqual(['GET /v1/wardens']);
  });

  it('refuses, before signing, a ballot mode whose packing exceeds 24 lanes', async () => {
    const watched = watchedSigner(signer);
    const { h } = setup(undefined, { signer: watched.signer });
    // 64 fields of a value up to 2^20 at weight 2^20: far more than 24 lanes of packing.
    const wide = {
      ...MODE,
      numFields: 64,
      maxValue: 1n << 20n,
      maxValueSum: 64n << 20n,
    };
    const err = await failure(
      h.organizer.createElection({ ...config(), ballot: { mode: wide, maxWeight: 1n << 20n } })
    );
    expect(err).toBeInstanceOf(InvalidInputError);
    expect(err).toMatchObject({ reason: 'ballot' });
    expect(watched.requests).toHaveLength(0);
    expect(h.hub.posts()).toHaveLength(0);
  });

  describe('the snapshot', () => {
    it('refuses each redundant field of a saved draft, alone, before any stage and the signer', async () => {
      const watched = watchedSigner(signer);
      const { h } = setup(undefined, { signer: watched.signer });
      const prepared = await draft(h, 'census');
      const paths = redundantPaths(prepared);
      expect(paths.length).toBeGreaterThanOrEqual(20);
      let hooks = 0;
      for (const path of paths) {
        const err = await failure(
          h.organizer.submitElection(mutate(prepared, path), {
            onProgress: () => void hooks++,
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
      const prepared = await draft(h, 'census');
      const { policy } = prepared;
      const cases: [string, PreparedElection, string][] = [
        ['census', { ...prepared, census: flipped(prepared.census) }, 'census'],
        ['policy', { ...prepared, policy: { ...policy, bytes: flipped(policy.bytes) } }, 'policy'],
        ['no policy', { ...prepared, policy: null as unknown as typeof policy }, 'prepared'],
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

    it('accepts a saved csp draft with its empty census', async () => {
      const { h } = setup();
      const prepared = await draft(h, 'csp');
      const saved = await parsePreparedElection(serializePreparedElection(prepared), {
        runtime,
      });
      expect(saved).toEqual(prepared);
      await expect(h.organizer.submitElection(saved)).resolves.toMatchObject({
        electionId: prepared.electionId,
      });
    });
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
      const prepared = await draft(h, 'census');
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
      const prepared = await draft(h, 'census');
      const params = Uint8Array.from(Buffer.from(prepared.paramsHex, 'hex'));
      const endAt = 1 + 32 + 32 + 4 + 8 + 8;
      params[endAt] ^= 1;
      // The policy embeds the canonical params after its version and their length.
      const policy = new Uint8Array(prepared.policy.bytes);
      policy[1 + varint(params.length).length + endAt] ^= 1;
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
          policy,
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
      const prepared = await draft(h, 'census');
      const err = await failure(h.organizer.submitElection(prepared));
      expect(err).toMatchObject({ name: 'ElectionSubmissionError', outcome: 'not_submitted' });
      expect((err as ElectionSubmissionError).cause).toBeInstanceOf(HubApiError);
      expect(h.hub.requests.map(r => r.method)).toEqual(['POST']);
    });

    it('a refusal is not_submitted and is not retried', async () => {
      const { h } = setup(req =>
        req.method === 'POST' ? { status: 422, body: apiError('InvalidParams') } : undefined
      );
      const prepared = await draft(h, 'census');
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
      const prepared = await draft(h, 'census');
      const err = await failure(h.organizer.submitElection(prepared));
      expect(err).toMatchObject({ outcome: 'not_submitted', retryable: true });
      expect(h.time.state.sleeps).toEqual([2_000, 2_000]);
    });
  });

  describe('cancellation (AC10)', () => {
    type Stage = 'wardens' | 'onPrepared' | 'signing' | 'post' | 'retry-wait' | 'busy-wait';
    const STAGES: Stage[] = ['wardens', 'onPrepared', 'signing', 'post', 'retry-wait', 'busy-wait'];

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
        ['retry-wait', 'busy-wait'].includes(stage) && ms === 250 ? (arrive(), true) : false;
      const shape = stage === 'wardens' ? undefined : set.committee;
      const err = await failure(
        h.organizer.createElection(electionConfig('census', shape, cspPublicKey), {
          signal: controller.signal,
          onPrepared: () => {
            if (stage === 'onPrepared') {
              arrive();
              return new Promise(() => undefined);
            }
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
      const prepared = await draft(h, 'census');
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
      const prepared = await draft(h, 'census');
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
      const prepared = await draft(h, 'census');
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
      const prepared = await draft(h, 'census');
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
      const base = config('census');
      const bad = [-(2n ** 64n), 2n ** 64n, 2n ** 64n + 1n, 2 ** 53, 1.5, Number.NaN, Infinity];
      const cases = [
        ...bad.map(v => ({ ...base, end: v as number })),
        ...bad.map(v => ({ ...base, ballot: { mode: MODE, maxWeight: v } })),
        ...bad.map(v => ({
          ...base,
          ballot: { mode: { ...MODE, maxValueSum: v as bigint }, maxWeight: 4n },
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
    const prepared = await draft(h, 'census');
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
