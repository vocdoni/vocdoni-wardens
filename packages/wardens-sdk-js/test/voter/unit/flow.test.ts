import {
  BallotError,
  BallotSubmissionError,
  ElectionNotReadyError,
  HubApiError,
  HubNetworkError,
  InvalidInputError,
  NotInitializedError,
  SignerError,
  TrustAnchorError,
  VerificationError,
  WaitTimeoutError,
} from '../../../src/errors';
import { nextWait } from '../../../src/hub/retry';
import { fromWasmErrorObject } from '../../../src/runtime/errors';
import { VoterService, type BuiltBallot, type CastProgress } from '../../../src/voter';
import {
  EID,
  END,
  PARAMS_HEX,
  apiErrorJson,
  digestAt,
  fakeVoter,
  signerDouble,
  type FakeVoterOptions,
} from '../../helpers/fakeVoter';
import { recordingSleep, stuckSleep, type Answer, type Seen } from '../../helpers/voterHub';

const ELECTION = `/v1/elections/${EID}`;
const BATCHES = `${ELECTION}/batches`;
const FIRST = digestAt(1_500);
const packages = (digest: string) => `${ELECTION}/packages/${digest}`;
const ballotRoute = (digest: string) => `/explorer/v1/elections/${EID}/ballots/${digest}`;

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );

const logged = (over: Record<string, unknown> = {}) => ({
  status: 'logged',
  batchNo: 3,
  castAt: '2026-12-16T10:00:00Z',
  cds: [],
  counted: null,
  excluded: null,
  nonce: '00'.repeat(32),
  position: 0,
  sizeBytes: 10,
  superseded: false,
  version: 2,
  voterId: 'a7'.repeat(32),
  weight: '1',
  ...over,
});

const fate = (value: Record<string, unknown>): Answer => ({
  json: {
    batchNo: null,
    position: null,
    nackedBy: null,
    rejectedBy: null,
    queued: null,
    refused: null,
    ...value,
  },
});

/** A 202 of `POST /batches` with one outcome (the JSON of `decode_submit_response`). */
const outcome = (value: Record<string, unknown>): Answer => ({
  json: { outcomes: [{ seq: null, batchNo: null, position: null, error: null, ...value }] },
});
const QUEUED = outcome({ outcome: 'queued', seq: 0 });

/** A hub serving the election and accepting ballots; `over` answers first. */
const hub =
  (over: (req: Seen) => Answer | undefined = () => undefined) =>
  (req: Seen): Answer => {
    const a = over(req);
    if (a) return a;
    if (req.method === 'GET' && req.path === ELECTION) return { bytes: new Uint8Array([1]) };
    if (req.method === 'POST' && req.path === BATCHES) return QUEUED;
    if (
      req.method === 'GET' &&
      (req.path === `${ELECTION}/policy` || req.path === `${ELECTION}/census`)
    )
      return { bytes: new Uint8Array([3]) };
    if (req.method === 'GET' && req.path.startsWith(`${ELECTION}/batches/`))
      return { bytes: new Uint8Array([2]) };
    if (req.method === 'GET' && req.path.startsWith('/explorer/v1/'))
      return { status: 404, json: { error: 'not found', code: 4044 } };
    return apiErrorJson(404, 'NotFound');
  };

const rejected = (error: string, min?: number): Answer =>
  outcome({ outcome: 'refused', error, ...(min === undefined ? {} : { min: String(min) }) });

const setup = (over?: (req: Seen) => Answer | undefined, options?: FakeVoterOptions) => {
  const env = fakeVoter(hub(over), options);
  return { ...env, voter: new VoterService(env.ctx) };
};

const BALLOT = { electionId: EID, votes: [1, 0] };
// One second past CLOCK_SKEW (300 s).
const SKEW_PLUS = 301;

describe('castBallot', () => {
  it('signs once, hands the ballot to onBuilt before its POST and returns it queued', async () => {
    const { voter, hub: h, double } = setup();
    const order: string[] = [];
    const stages: CastProgress[] = [];
    const built: BuiltBallot[] = [];
    const result = await voter.castBallot(BALLOT, {
      onBuilt: b => {
        order.push(`onBuilt posts=${h.count('POST', BATCHES)}`);
        built.push(b);
      },
      onProgress: e => stages.push(e),
    });
    expect(order).toEqual(['onBuilt posts=0']);
    expect(result).toEqual({
      receipt: { electionId: EID, pkgDigest: FIRST, paramsHex: PARAMS_HEX },
      pkgDigest: FIRST,
      castAt: 1_500,
      status: 'queued',
      batchNo: null,
      logHead: null,
      signers: [],
      recast: false,
      attempts: 1,
    });
    expect(built[0]).toMatchObject({
      pkgDigest: FIRST,
      castAt: 1_500,
      weight: 1n,
      proofBytes: 1000,
    });
    expect(double.requests).toHaveLength(1);
    expect(double.requests[0]).toMatchObject({ purpose: 'ballot', paramsHex: PARAMS_HEX });
    expect(stages.map(s => s.stage)).toEqual([
      'key-set',
      'policy',
      'weight',
      'building',
      'proving',
      'signing',
      'submitting',
    ]);
  });

  it('clamps cast_at to the window and keeps the census weight', async () => {
    const { voter, fake } = setup(undefined, { clock: () => 9_999 });
    const result = await voter.castBallot(BALLOT);
    expect(result.castAt).toBe(END);
    expect(fake.log).toContain('policy_open');
    expect(fake.log).toContain('census_weight');
    expect(fake.log).toContain('ballot_prepare');
  });

  it('is not ready while the election has no key set', async () => {
    const { voter, fake, double } = setup();
    fake.ops.keyset_open = () => {
      throw new ElectionNotReadyError('key_set');
    };
    expect(await failure(voter.castBallot(BALLOT))).toMatchObject({
      name: 'ElectionNotReadyError',
      what: 'key_set',
    });
    expect(double.requests).toEqual([]);
  });

  it('is not ready while the hub serves no policy', async () => {
    const { voter, double } = setup(req =>
      req.path === `${ELECTION}/policy` ? apiErrorJson(404, 'NotFound') : undefined
    );
    expect(await failure(voter.castBallot(BALLOT))).toMatchObject({
      name: 'ElectionNotReadyError',
      what: 'policy',
    });
    expect(double.requests).toEqual([]);
  });

  it('refuses every value of the integer boundary before any WASM call, signature or request', async () => {
    const bad: unknown[] = [
      -(2n ** 64n),
      -(2n ** 65n),
      2n ** 64n,
      2n ** 64n + 1n,
      2 ** 53,
      -1,
      0.5,
      NaN,
      Infinity,
      -Infinity,
      '1',
    ];
    for (const value of bad) {
      for (const config of [
        { ...BALLOT, votes: [value, 0] },
        { ...BALLOT, weight: value },
      ]) {
        const { voter, fake, hub: h, double } = setup();
        const err = await failure(voter.castBallot(config as never));
        expect(err, String(value)).toBeInstanceOf(InvalidInputError);
        expect(err).toMatchObject({ reason: 'integer' });
        expect(fake.log).toEqual([]);
        expect(h.seen).toEqual([]);
        expect(double.requests).toEqual([]);
      }
    }
  });

  it('needs init, a trusted list and a signer before anything else', async () => {
    const none = setup(undefined, { trustedWardens: null });
    for (const call of [
      () => none.voter.buildBallot(BALLOT),
      () => none.voter.castBallot(BALLOT),
      () => none.voter.submitBallot({} as BuiltBallot),
    ]) {
      expect(await failure(call())).toMatchObject({ name: 'TrustAnchorError', reason: 'missing' });
    }
    expect(none.hub.seen).toEqual([]);
    const unsigned = setup(undefined, { signer: null });
    expect(await failure(unsigned.voter.castBallot(BALLOT))).toMatchObject({
      name: 'SignerError',
      reason: 'missing',
    });
    const early = setup();
    early.ctx.requireInit = what => {
      throw new NotInitializedError(what);
    };
    expect(await failure(early.voter.castBallot(BALLOT))).toBeInstanceOf(NotInitializedError);
    expect(early.hub.seen).toEqual([]);
  });

  it('turns a signer failure into SignerError before any POST', async () => {
    const device = signerDouble(() => Promise.reject(new Error('unplugged')));
    const { voter, hub: h } = setup(undefined, { signer: device.signer });
    const err = await failure(voter.castBallot(BALLOT));
    expect(err).toBeInstanceOf(SignerError);
    expect(err).toMatchObject({ reason: 'rejected' });
    expect(h.count('POST', BATCHES)).toBe(0);
  });

  it('retries on Rust’s schedule: attempts and waits equal, request time not counted', async () => {
    for (const [jitter, expected] of [
      [0, [250, 500, 1000, 2000, 4000, 8000, 10000, 10000, 10000, 10000, 4250]],
      [1000, [375, 750, 1500, 3000, 6000, 12000, 15000, 15000, 6375]],
    ] as const) {
      let clock = 0;
      const waits = recordingSleep(ms => (clock += ms));
      const { voter, hub: h } = setup(
        req => {
          if (req.method !== 'POST') return undefined;
          clock += 45_000;
          return apiErrorJson(503, 'Unavailable');
        },
        { sleep: waits.sleep, jitter: () => jitter }
      );
      const err = await failure(voter.castBallot(BALLOT));
      expect(waits.waits).toEqual(expected);
      expect(waits.waits.reduce((a, b) => a + b, 0)).toBe(60_000);
      expect(h.count('POST', BATCHES)).toBe(expected.length + 1);
      expect(clock).toBeGreaterThan(300_000);
      // The TS schedule is the port of RetryPolicy::next_wait.
      expect(nextWait(250, 1, undefined, 0, jitter)).toBe(expected[0]);
      expect(err).toBeInstanceOf(BallotSubmissionError);
      expect(err).toMatchObject({ outcome: 'unknown', retryable: true, recast: false });
      expect((err as BallotSubmissionError).cause).toBeInstanceOf(HubApiError);
    }
  });

  it('waits a longer Retry-After before the next try', async () => {
    let tries = 0;
    const { voter, waits } = setup(req =>
      req.method === 'POST' && tries++ === 0
        ? { ...apiErrorJson(503, 'Busy'), headers: { 'retry-after': '3' } }
        : undefined
    );
    await voter.castBallot(BALLOT);
    expect(waits.waits).toEqual([3000]);
  });

  it('keeps the receipt when every answer is dropped after a commit; the receipt then resolves', async () => {
    const { voter, hub: h } = setup(req => (req.method === 'POST' ? { drop: true } : undefined), {
      retry: { attempts: 3, backoffMs: 1 },
    });
    let saved: BuiltBallot | undefined;
    const err = await failure(voter.castBallot(BALLOT, { onBuilt: b => void (saved = b) }));
    expect(err).toBeInstanceOf(BallotSubmissionError);
    expect(err).toMatchObject({
      outcome: 'unknown',
      castAt: 1_500,
      recast: false,
      receipt: saved?.receipt,
    });
    expect((err as BallotSubmissionError).cause).toBeInstanceOf(HubNetworkError);
    expect(h.count('POST', BATCHES)).toBe(3);

    const after = setup(req =>
      req.path === packages(FIRST) ? fate({ fate: 'logged', batchNo: 3, position: 0 }) : undefined
    );
    const status = await after.voter.getBallotStatus(EID, saved?.receipt.pkgDigest ?? '');
    expect(status).toMatchObject({ status: 'logged', batchNo: 3, certified: true });
  });

  it('recasts once at the hub’s min after CastAtBehind, with onBuilt before each first POST', async () => {
    let posts = 0;
    const { voter, double } = setup(req =>
      req.method === 'POST' && posts++ === 0 ? rejected('CastAtBehind', 1_700) : undefined
    );
    const built: number[] = [];
    const result = await voter.castBallot(BALLOT, {
      onBuilt: b => void built.push(b.castAt),
    });
    expect(built).toEqual([1_500, 1_700]);
    expect(double.requests).toHaveLength(2);
    expect(result).toMatchObject({
      recast: true,
      castAt: 1_700,
      pkgDigest: digestAt(1_700),
      attempts: 2,
      receipt: { pkgDigest: digestAt(1_700) },
    });
  });

  it('keeps the recast’s receipt when every answer to it is dropped', async () => {
    let posts = 0;
    const { voter } = setup(
      req =>
        req.method !== 'POST'
          ? undefined
          : posts++ === 0
            ? rejected('CastAtBehind', 1_700)
            : { drop: true },
      { retry: { attempts: 3, backoffMs: 1 } }
    );
    const saved: BuiltBallot[] = [];
    const err = await failure(voter.castBallot(BALLOT, { onBuilt: b => void saved.push(b) }));
    expect(err).toBeInstanceOf(BallotSubmissionError);
    expect(err).toMatchObject({
      outcome: 'unknown',
      recast: true,
      castAt: 1_700,
      receipt: saved[1].receipt,
    });
    expect(posts).toBe(4);
  });

  it('throws a second CastAtBehind and never recasts twice', async () => {
    const {
      voter,
      double,
      hub: h,
    } = setup(req => (req.method === 'POST' ? rejected('CastAtBehind', 1_700) : undefined));
    const err = await failure(voter.castBallot(BALLOT));
    expect(err).toBeInstanceOf(BallotSubmissionError);
    expect(err).toMatchObject({ recast: true, outcome: 'unknown', castAt: 1_700 });
    expect((err as BallotSubmissionError).cause).toMatchObject({
      name: 'BallotError',
      reason: 'CastAtBehind',
      min: 1_700,
    });
    expect(double.requests).toHaveLength(2);
    expect(h.count('POST', BATCHES)).toBe(2);
  });

  it('refuses a min beyond end + 300 or beyond the clock + 300 without signing again', async () => {
    for (const [clock, min] of [
      [1_900, END + SKEW_PLUS],
      [1_500, 1_500 + SKEW_PLUS],
    ]) {
      const {
        voter,
        double,
        hub: h,
      } = setup(req => (req.method === 'POST' ? rejected('CastAtBehind', min) : undefined), {
        clock: () => clock,
      });
      const err = await failure(voter.castBallot(BALLOT));
      expect(err).toBeInstanceOf(BallotSubmissionError);
      expect(err).toMatchObject({ recast: false, outcome: 'unknown', castAt: clock });
      expect((err as BallotSubmissionError).cause).toMatchObject({
        name: 'BallotError',
        reason: 'cast_at_bound',
        min,
      });
      expect(double.requests).toHaveLength(1);
      expect(h.count('POST', BATCHES)).toBe(1);
    }
  });

  it('gives queued for an already queued ballot and throws a refusal without retrying it', async () => {
    const again = setup(req =>
      req.method === 'POST' ? outcome({ outcome: 'alreadyQueued', seq: 7 }) : undefined
    );
    expect(await again.voter.castBallot(BALLOT)).toMatchObject({
      status: 'queued',
      batchNo: null,
      logHead: null,
      signers: [],
    });

    for (const code of ['QuarantineFull', 'NotInCensus', 'ReusedNonce', 'VoterQueueFull']) {
      const full = setup(req => (req.method === 'POST' ? rejected(code) : undefined));
      const err = await failure(full.voter.castBallot(BALLOT));
      expect(err).toBeInstanceOf(BallotSubmissionError);
      expect((err as BallotSubmissionError).cause).toMatchObject({
        name: 'BallotError',
        reason: code,
        retryable: code === 'QuarantineFull',
      });
      expect((err as BallotSubmissionError).retryable).toBe(code === 'QuarantineFull');
      expect(full.hub.count('POST', BATCHES)).toBe(1);
    }
  });

  describe('DuplicatePackage after a resend', () => {
    const resend =
      (status: Answer) =>
      (req: Seen): Answer | undefined => {
        if (req.method === 'POST')
          return postsSeen++ === 0 ? { drop: true } : rejected('DuplicatePackage');
        if (req.path === packages(FIRST)) return status;
        return undefined;
      };
    let postsSeen = 0;
    beforeEach(() => {
      postsSeen = 0;
    });

    it('Logged: the batch certificate is checked, then logged', async () => {
      const {
        voter,
        hub: h,
        fake,
      } = setup(resend(fate({ fate: 'logged', batchNo: 3, position: 0 })));
      const result = await voter.castBallot(BALLOT);
      expect(result).toMatchObject({
        status: 'logged',
        batchNo: 3,
        logHead: 'dd'.repeat(32),
        attempts: 2,
      });
      expect(fake.log).toContain('batch_certified');
      expect(h.count('GET', `${ELECTION}/batches/3/digests`)).toBe(1);
      expect(h.count('GET', `${ELECTION}/batches/3/packages`)).toBe(0);
    });

    it('Logged with a certificate that fails: VerificationError, never logged', async () => {
      const { voter, fake } = setup(resend(fate({ fate: 'logged', batchNo: 3, position: 0 })));
      fake.ops.batch_certified = () => {
        throw new VerificationError('certificate', 'below q');
      };
      const err = await failure(voter.castBallot(BALLOT));
      expect(err).toBeInstanceOf(BallotSubmissionError);
      expect((err as BallotSubmissionError).cause).toMatchObject({
        name: 'VerificationError',
        reason: 'certificate',
      });
    });

    it('Quarantined: quarantined', async () => {
      const { voter } = setup(resend(fate({ fate: 'quarantined', nackedBy: [2] })));
      expect(await voter.castBallot(BALLOT)).toMatchObject({ status: 'quarantined' });
    });

    it('Queued: queued', async () => {
      const queued = { seq: 4, ahead: 2, sinceMs: 1, retryAfterMs: 1_000, blocked: null };
      const { voter } = setup(resend(fate({ fate: 'queued', queued })));
      expect(await voter.castBallot(BALLOT)).toMatchObject({ status: 'queued' });
    });

    it('Refused: BallotError with the reason', async () => {
      const refused = { error: 'ElectionClosed', atMs: 1 };
      const { voter } = setup(resend(fate({ fate: 'refused', refused })));
      const err = await failure(voter.castBallot(BALLOT));
      expect((err as BallotSubmissionError).cause).toMatchObject({
        name: 'BallotError',
        reason: 'ElectionClosed',
      });
    });

    it('Rejected: BallotError rejected with the warden index', async () => {
      const { voter } = setup(resend(fate({ fate: 'rejected', rejectedBy: 2 })));
      const err = await failure(voter.castBallot(BALLOT));
      expect((err as BallotSubmissionError).cause).toMatchObject({
        name: 'BallotError',
        reason: 'rejected',
        rejectedBy: 2,
      });
    });

    it('Unknown: the original DuplicatePackage', async () => {
      const { voter } = setup(resend(fate({ fate: 'unknown' })));
      const err = await failure(voter.castBallot(BALLOT));
      expect((err as BallotSubmissionError).cause).toMatchObject({
        name: 'BallotError',
        reason: 'DuplicatePackage',
      });
    });
  });

  it('certifies an already logged ballot, and throws VerificationError when that fails', async () => {
    const answer = outcome({ outcome: 'alreadyLogged', batchNo: 3, position: 0 });
    const ok = setup(req => (req.method === 'POST' ? answer : undefined));
    expect(await ok.voter.castBallot(BALLOT)).toMatchObject({
      status: 'logged',
      batchNo: 3,
      logHead: 'dd'.repeat(32),
      signers: [1, 2],
    });
    expect(ok.hub.count('GET', `${ELECTION}/batches/3/digests`)).toBe(1);
    expect(ok.hub.count('GET', `${ELECTION}/batches/3/packages`)).toBe(0);

    const { voter, fake } = setup(req => (req.method === 'POST' ? answer : undefined));
    fake.ops.batch_certified = () => {
      throw new VerificationError('certificate', 'not the package sent');
    };
    const err = await failure(voter.castBallot(BALLOT));
    expect(err).toMatchObject({ name: 'BallotSubmissionError', outcome: 'unknown' });
    expect((err as BallotSubmissionError).cause).toBeInstanceOf(VerificationError);
  });

  it('stops before anything is sent when onBuilt throws', async () => {
    const { voter, hub: h } = setup();
    const err = await failure(
      voter.castBallot(BALLOT, {
        onBuilt: () => Promise.reject(new Error('disk full')),
      })
    );
    expect(err).toMatchObject({ name: 'BallotSubmissionError', outcome: 'not_submitted' });
    expect((err as BallotSubmissionError).cause).toEqual(new Error('disk full'));
    expect(h.count('POST', BATCHES)).toBe(0);
  });

  it('ignores an onProgress that throws', async () => {
    const { voter, logs } = setup();
    await voter.castBallot(BALLOT, {
      onProgress: () => {
        throw new Error('ui gone');
      },
    });
    expect(logs.text()).toContain('onProgress threw');
  });
});

describe('cancellation', () => {
  const abortedAt = async (
    point: 'election' | 'signer' | 'onBuilt' | 'post' | 'retry' | 'recast-sign' | 'recast-post',
    expected: { submission: false } | { submission: true; outcome: string; recast: boolean }
  ) => {
    const controller = new AbortController();
    const reason = new DOMException('stopped', 'AbortError');
    const abort = () => controller.abort(reason);
    let posts = 0;
    const stuck = stuckSleep();
    const signer = signerDouble(async () => {
      const recast = posts > 0;
      if ((point === 'signer' && !recast) || (point === 'recast-sign' && recast)) {
        abort();
        await new Promise(r => setTimeout(r, 5));
      }
      return new Uint8Array(3309);
    });
    const env = fakeVoter(
      hub(req => {
        if (req.method === 'GET' && req.path === ELECTION && point === 'election') {
          abort();
          return { hang: true };
        }
        if (req.method !== 'POST') return undefined;
        posts++;
        if (point === 'post') {
          abort();
          return { hang: true };
        }
        if (point === 'retry') {
          setImmediate(abort);
          return apiErrorJson(503, 'Busy');
        }
        if (point.startsWith('recast')) {
          if (posts === 1) return rejected('CastAtBehind', 1_600);
          abort();
          return { hang: true };
        }
        return undefined;
      }),
      { signer: signer.signer, sleep: stuck.sleep }
    );
    const voter = new VoterService(env.ctx);
    const err = await failure(
      voter.castBallot(BALLOT, {
        signal: controller.signal,
        onBuilt: () => {
          if (point === 'onBuilt') abort();
        },
      })
    );
    await new Promise(r => setTimeout(r, 20));
    if (expected.submission) {
      expect(err, point).toBeInstanceOf(BallotSubmissionError);
      expect(err).toMatchObject({ outcome: expected.outcome, recast: expected.recast });
      expect((err as BallotSubmissionError).cause).toBe(reason);
    } else {
      expect(err, point).toBe(reason);
    }
    expect(env.hub.pending(), point).toBe(0);
    expect(stuck.pending(), point).toBe(0);
    return env;
  };

  it('rejects with the reason before a ballot is signed, sending nothing', async () => {
    for (const point of ['election', 'signer'] as const) {
      const env = await abortedAt(point, { submission: false });
      expect(env.hub.count('POST', BATCHES)).toBe(0);
    }
    const controller = new AbortController();
    controller.abort();
    const { voter, hub: h } = setup();
    expect(await failure(voter.castBallot(BALLOT, { signal: controller.signal }))).toBe(
      controller.signal.reason
    );
    expect(h.seen).toEqual([]);
  });

  it('rejects with BallotSubmissionError once a ballot is signed', async () => {
    const env = await abortedAt('onBuilt', {
      submission: true,
      outcome: 'not_submitted',
      recast: false,
    });
    expect(env.hub.count('POST', BATCHES)).toBe(0);
    await abortedAt('post', { submission: true, outcome: 'unknown', recast: false });
    await abortedAt('retry', { submission: true, outcome: 'unknown', recast: false });
    await abortedAt('recast-sign', { submission: true, outcome: 'unknown', recast: false });
    await abortedAt('recast-post', { submission: true, outcome: 'unknown', recast: true });
  });

  it('ends a status wait with the reason and leaves no wait behind', async () => {
    const stuck = stuckSleep();
    const { voter } = setup(
      req => (req.path === packages(FIRST) ? fate({ fate: 'unknown' }) : undefined),
      { sleep: stuck.sleep }
    );
    const controller = new AbortController();
    const waiting = failure(voter.waitForBallotStatus(EID, FIRST, { signal: controller.signal }));
    await new Promise(r => setTimeout(r, 10));
    controller.abort();
    expect(await waiting).toBe(controller.signal.reason);
    expect(stuck.pending()).toBe(0);
  });
});

describe('submitBallot', () => {
  const ballot = (castAt = 1_500): BuiltBallot => ({
    electionId: EID,
    pkgDigest: digestAt(castAt),
    voterId: 'a7'.repeat(32),
    castAt,
    weight: 1n,
    envelope: new TextEncoder().encode(`envelope@${castAt}`),
    proofBytes: 0,
    receipt: { electionId: EID, pkgDigest: digestAt(castAt), paramsHex: PARAMS_HEX },
  });

  it('opens the key set pinned to the receipt, without the θ rule, and never signs', async () => {
    const { voter, fake, double } = setup();
    const opened: unknown[][] = [];
    const open = fake.ops.keyset_open;
    fake.ops.keyset_open = (...args) => {
      opened.push(args);
      return open?.(...args) as never;
    };
    let seen: BuiltBallot | undefined;
    const result = await voter.submitBallot(ballot(), { onBuilt: b => void (seen = b) });
    expect(result).toMatchObject({ status: 'queued', pkgDigest: FIRST, recast: false });
    expect(seen?.pkgDigest).toBe(FIRST);
    expect(opened[0][3]).toBe(false);
    expect(opened[0][5]).toEqual(new Uint8Array([5, ...new Array<number>(32).fill(0xe1)]));
    expect(double.requests).toEqual([]);
  });

  it('throws CastAtBehind with its min', async () => {
    const { voter, double } = setup(req =>
      req.method === 'POST' ? rejected('CastAtBehind', 1_700) : undefined
    );
    const err = await failure(voter.submitBallot(ballot()));
    expect(err).toMatchObject({ name: 'BallotSubmissionError', outcome: 'unknown' });
    expect((err as BallotSubmissionError).cause).toMatchObject({
      reason: 'CastAtBehind',
      min: 1_700,
    });
    expect(double.requests).toEqual([]);
  });

  it('refuses an envelope that is not the receipt’s ballot before anything is sent', async () => {
    const { voter, hub: h } = setup();
    const other = { ...ballot(), receipt: { ...ballot().receipt, pkgDigest: digestAt(1) } };
    expect(await failure(voter.submitBallot(other))).toMatchObject({
      name: 'InvalidInputError',
      reason: 'ballot',
    });
    expect(h.count('POST', BATCHES)).toBe(0);
  });
});

describe('ballot statuses', () => {
  const at = (answers: Answer[], explorer?: Answer) => {
    let n = 0;
    return (req: Seen): Answer | undefined => {
      if (req.path === packages(FIRST)) return answers[Math.min(n++, answers.length - 1)];
      if (req.path === ballotRoute(FIRST) && explorer) return explorer;
      return undefined;
    };
  };

  it('maps the protocol fate and refines a logged package with the explorer route', async () => {
    const cases: [Answer, Answer | undefined, Record<string, unknown>][] = [
      [fate({ fate: 'unknown' }), undefined, { status: 'unknown', certified: false }],
      [
        fate({ fate: 'quarantined', nackedBy: [1] }),
        undefined,
        { status: 'quarantined', batchNo: null },
      ],
      [fate({ fate: 'rejected', rejectedBy: 3 }), undefined, { status: 'rejected', rejectedBy: 3 }],
      [
        fate({
          fate: 'queued',
          queued: { seq: 9, ahead: 4, sinceMs: 1, retryAfterMs: 2_000, blocked: 'committee' },
        }),
        undefined,
        {
          status: 'queued',
          queue: { ahead: 4, retryAfterMs: 2_000, blocked: 'committee' },
          refused: null,
        },
      ],
      [
        fate({ fate: 'refused', refused: { error: 'CastAtBehind', min: '1700', atMs: 1 } }),
        undefined,
        { status: 'refused', queue: null, refused: { reason: 'CastAtBehind', min: 1_700 } },
      ],
      [
        fate({ fate: 'logged', batchNo: 3, position: 9 }),
        undefined,
        { status: 'logged', batchNo: 3, position: 0, certified: true },
      ],
      [
        fate({ fate: 'logged', batchNo: 3, position: 0 }),
        { json: logged({ superseded: true }) },
        { status: 'superseded' },
      ],
      [
        fate({ fate: 'logged', batchNo: 3, position: 0 }),
        { json: logged({ excluded: true }) },
        { status: 'excluded' },
      ],
      [
        fate({ fate: 'logged', batchNo: 3, position: 0 }),
        { json: logged({ counted: true }) },
        { status: 'counted', certified: true, trust: 'hub' },
      ],
    ];
    for (const [answer, explorer, want] of cases) {
      const { voter } = setup(at([answer], explorer));
      expect(await voter.getBallotStatus(EID, FIRST)).toMatchObject(want);
    }
  });

  it('certifies a batch once and reuses it on later polls', async () => {
    const { voter, hub: h, fake } = setup(at([fate({ fate: 'logged', batchNo: 3, position: 0 })]));
    for (let i = 0; i < 3; i++) await voter.getBallotStatus(EID, FIRST);
    expect(h.count('GET', `${ELECTION}/batches/3/digests`)).toBe(1);
    expect(h.count('GET', `${ELECTION}/batches/3/packages`)).toBe(0);
    expect(h.count('GET', ELECTION)).toBe(1);
    expect(fake.log.filter(op => op === 'batch_certified')).toHaveLength(1);
  });

  it('throws when the certificate fails, and certified: false only without certify', async () => {
    const {
      voter,
      fake,
      hub: h,
    } = setup(at([fate({ fate: 'logged', batchNo: 3, position: 0 })]), { trustedWardens: null });
    expect(await failure(voter.getBallotStatus(EID, FIRST))).toBeInstanceOf(TrustAnchorError);
    expect(await voter.getBallotStatus(EID, FIRST, { certify: false })).toMatchObject({
      status: 'logged',
      certified: false,
    });
    expect(h.count('GET', `${ELECTION}/batches/3/digests`)).toBe(0);

    const strict = setup(at([fate({ fate: 'logged', batchNo: 3, position: 0 })]));
    strict.fake.ops.batch_certified = () => {
      throw new VerificationError('certificate', 'untrusted signer');
    };
    expect(await failure(strict.voter.getBallotStatus(EID, FIRST))).toMatchObject({
      name: 'VerificationError',
      reason: 'certificate',
    });
    expect(fake.log).not.toContain('batch_certified');
  });

  it('refuses a served batch other than the one the status names, and caches nothing', async () => {
    const { voter, hub: h } = setup(at([fate({ fate: 'logged', batchNo: 7, position: 0 })]));
    for (let i = 0; i < 2; i++) {
      expect(await failure(voter.getBallotStatus(EID, FIRST))).toMatchObject({
        name: 'VerificationError',
        reason: 'certificate',
      });
    }
    expect(h.count('GET', `${ELECTION}/batches/7/digests`)).toBe(2);
  });

  it('watch yields each change and ends at the target or a final fate', async () => {
    const unknown = fate({ fate: 'unknown' });
    const held = fate({ fate: 'quarantined', nackedBy: [1] });
    const inBatch = fate({ fate: 'logged', batchNo: 3, position: 0 });
    const runs: [Answer[], Answer | undefined, 'logged' | 'counted', string[]][] = [
      [
        [unknown, unknown, held, held, inBatch],
        undefined,
        'logged',
        ['unknown', 'quarantined', 'logged'],
      ],
      [
        [unknown, inBatch, inBatch],
        { json: logged({ counted: true }) },
        'counted',
        ['unknown', 'counted'],
      ],
      [
        [unknown, fate({ fate: 'rejected', rejectedBy: 1 })],
        undefined,
        'counted',
        ['unknown', 'rejected'],
      ],
      [[inBatch], { json: logged({ superseded: true }) }, 'counted', ['superseded']],
    ];
    for (const [answers, explorer, target, want] of runs) {
      const { voter } = setup(at(answers, explorer));
      const seen: string[] = [];
      for await (const s of voter.watchBallotStatus(EID, FIRST, { target })) seen.push(s.status);
      expect(seen).toEqual(want);
      const again = setup(at(answers, explorer));
      expect((await again.voter.waitForBallotStatus(EID, FIRST, { target })).status).toBe(
        want[want.length - 1]
      );
    }
  });

  it('times out with WaitTimeoutError, by default after 120 s for logged and 600 s for counted', async () => {
    for (const [target, limit] of [
      ['logged', 120_000],
      ['counted', 600_000],
    ] as const) {
      let now = 0;
      const waits = recordingSleep(ms => (now += ms));
      const { voter } = setup(at([fate({ fate: 'unknown' })]), {
        sleep: waits.sleep,
        nowMs: () => now,
      });
      const err = await failure(voter.waitForBallotStatus(EID, FIRST, { target }));
      expect(err).toBeInstanceOf(WaitTimeoutError);
      expect(err).toMatchObject({ waitedMs: limit });
      expect(waits.waits.every(ms => ms <= 10_000)).toBe(true);
    }
  });

  it('waits past its timeout while the queue moves, and times out a queue that stalls', async () => {
    const queued = (ahead: number) =>
      fate({
        fate: 'queued',
        queued: { seq: 60_000, ahead, sinceMs: 1, retryAfterMs: 10_000, blocked: null },
      });
    const inBatch = fate({ fate: 'logged', batchNo: 3, position: 0 });
    // About 300 s of a queue whose `ahead` falls at every poll, then logged.
    let now = 0;
    const waits = recordingSleep(ms => (now += ms));
    const moving = Array.from({ length: 31 }, (_, i) => queued(60_000 - i * 2_000));
    const { voter } = setup(at([...moving, inBatch]), { sleep: waits.sleep, nowMs: () => now });
    expect((await voter.waitForBallotStatus(EID, FIRST)).status).toBe('logged');
    expect(now).toBeGreaterThanOrEqual(300_000);

    let then = 0;
    const stalled = recordingSleep(ms => (then += ms));
    const stuck = setup(at([queued(60_000)]), { sleep: stalled.sleep, nowMs: () => then });
    const err = await failure(stuck.voter.waitForBallotStatus(EID, FIRST));
    expect(err).toBeInstanceOf(WaitTimeoutError);
    expect(err).toMatchObject({ waitedMs: 120_000 });

    // A hint as large as it gets extends the wait 40 s past the last move, no more.
    let clock = 0;
    const huge = recordingSleep(ms => {
      clock += ms;
      if (clock > 10_000_000) throw new Error('the wait never ended');
    });
    const hinted = (ahead: number) =>
      fate({
        fate: 'queued',
        queued: { seq: 9, ahead, sinceMs: 1, retryAfterMs: Number.MAX_SAFE_INTEGER, blocked: null },
      });
    const lastMove = 150_000;
    const steps = Array.from({ length: 16 }, (_, i) => hinted(1_000 - i));
    const far = setup(at(steps), { sleep: huge.sleep, nowMs: () => clock });
    const late = await failure(far.voter.waitForBallotStatus(EID, FIRST));
    expect(late).toBeInstanceOf(WaitTimeoutError);
    expect((late as WaitTimeoutError).waitedMs).toBeLessThanOrEqual(lastMove + 40_000);
  });

  it('polls at the hub hint, from 250 ms to 10 s, doubling without one, until refused', async () => {
    let now = 0;
    const waits = recordingSleep(ms => (now += ms));
    const queued = (retryAfterMs: number) =>
      fate({
        fate: 'queued',
        queued: { seq: 1, ahead: retryAfterMs, sinceMs: 1, retryAfterMs, blocked: null },
      });
    const refused = fate({ fate: 'refused', refused: { error: 'ElectionClosed', atMs: 1 } });
    const answers = [0, 0, 0, 0, 0, 0, 0, 1, 400, 3_000, 60_000].map(queued);
    const { voter } = setup(at([...answers, refused]), { sleep: waits.sleep, nowMs: () => now });
    const last = await voter.waitForBallotStatus(EID, FIRST);
    expect(last).toMatchObject({ status: 'refused', refused: { reason: 'ElectionClosed' } });
    expect(waits.waits).toEqual([
      250, 500, 1_000, 2_000, 4_000, 8_000, 10_000, 250, 400, 3_000, 10_000,
    ]);

    const hints = recordingSleep(ms => (now += ms));
    const hinted = setup(at([queued(3_000), queued(1), refused]), {
      sleep: hints.sleep,
      nowMs: () => now,
    });
    await hinted.voter.waitForBallotStatus(EID, FIRST, { pollIntervalMs: 1_000 });
    expect(hints.waits).toEqual([3_000, 1_000]);
  });
});

describe('logging and messages', () => {
  it('never carry the votes, the credential or the hub detail', async () => {
    const VOTE = 987654321987n;
    const DETAIL = 'CANARY-DETAIL-7f3a';
    const credential = new Uint8Array(3381).fill(0x5c);
    const { voter, logs } = setup(
      req => (req.method === 'POST' ? apiErrorJson(503, 'Unavailable', [], DETAIL) : undefined),
      { election: { csp: true }, retry: { attempts: 2, backoffMs: 1 } }
    );
    const err = (await failure(
      voter.castBallot({ electionId: EID, votes: [VOTE, 0], credential })
    )) as BallotSubmissionError;
    expect(err).toBeInstanceOf(BallotSubmissionError);
    expect((err.cause as HubApiError).detail).toBe(DETAIL);
    const written = [logs.text(), err.message, (err.cause as Error).message].join('\n');
    expect(written).not.toContain(DETAIL);
    expect(written).not.toContain(VOTE.toString());
    expect(written).not.toContain('5c'.repeat(16));
    expect(logs.lines.length).toBeGreaterThan(0);
  });
});

describe('WASM error objects of the voter', () => {
  it('map to their classes', () => {
    expect(fromWasmErrorObject({ kind: 'verification', reason: 'key_set' })).toMatchObject({
      name: 'VerificationError',
      reason: 'key_set',
    });
    expect(fromWasmErrorObject({ kind: 'electionNotReady', reason: 'key_set' })).toMatchObject({
      name: 'ElectionNotReadyError',
      what: 'key_set',
    });
    expect(fromWasmErrorObject({ kind: 'ballotRule', reason: 'vote_range' })).toMatchObject({
      name: 'BallotRuleError',
      reason: 'vote_range',
    });
    const bound = fromWasmErrorObject({ kind: 'ballot', reason: 'cast_at_bound', min: '2301' });
    expect(bound).toBeInstanceOf(BallotError);
    expect(bound).toMatchObject({ reason: 'cast_at_bound', min: 2301 });
    expect(
      fromWasmErrorObject({ kind: 'ballot', reason: 'cast_at_bound', min: '18446744073709551615' })
    ).toMatchObject({ min: undefined });
  });
});
