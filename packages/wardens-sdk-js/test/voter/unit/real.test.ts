import { randomBytes } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import { ExplorerApi } from '../../../src/api/ExplorerApi';
import { silentLogger } from '../../../src/config';
import {
  BallotRuleError,
  BallotSubmissionError,
  TrustAnchorError,
  VerificationError,
} from '../../../src/errors';
import { HubTransport } from '../../../src/hub/transport';
import { LocalSigner } from '../../../src/keys/localSigner';
import { checkSignRequest } from '../../../src/keys/signRequest';
import type { SignRequest, WardensSigner } from '../../../src/keys/types';
import { publicKeyToVoterId } from '../../../src/keys/voterId';
import { createRuntime } from '../../../src/runtime/create';
import { wasmApiErrorDecoder } from '../../../src/runtime/decoders';
import type { Runtime } from '../../../src/runtime/runtime';
import type { Lease } from '../../../src/runtime/work';
import { bytesToHex } from '../../../src/utils/hex';
import {
  parseBuiltBallot,
  serializeBuiltBallot,
  VoterService,
  type BallotConfig,
  type BuiltBallot,
} from '../../../src/voter';
import type { VoterContext } from '../../../src/voter/context';
import { REAL, REAL_WASM, REAL_WORKER } from '../../helpers/runtimeEnv';
import {
  VERIFIED,
  apiError,
  committedFromBatch,
  electionPath,
  flip,
  packageStatus,
} from '../../helpers/verifiedFixture';
import { voterHub, type Answer, type Seen } from '../../helpers/voterHub';

const HUB = 'http://hub.test:8700';
const BATCHES = `${electionPath}/batches`;
const NOW = VERIFIED.start + 60;
const WRONG_LIST = [1, 2, 3].map(i => `${bytesToHex(randomBytes(32))} warden-${i}`).join('\n');
const PREPARED = ['ballot_prepare', 'ballot_prepare_verified'];

const failure = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (err: unknown) => err
  );

/** The recorded election's `/v1` answers; `over` answers first. */
const served =
  (over: (req: Seen) => Answer | undefined = () => undefined) =>
  (req: Seen): Answer => {
    const a = over(req);
    if (a) return a;
    const bytes = req.method === 'GET' ? VERIFIED.routes.get(req.path) : undefined;
    return bytes ? { bytes } : { status: 404, bytes: apiError('NotFound') };
  };

/** An external signer: a LocalSigner behind the WardensSigner interface, its requests kept. */
const external = (inner: LocalSigner) => {
  const requests: SignRequest[] = [];
  const signer: WardensSigner = {
    algorithm: 'ML-DSA-65',
    getPublicKey: () => inner.getPublicKey(),
    sign: request => {
      requests.push(request);
      return inner.sign(request);
    },
  };
  return { signer, requests };
};

describe.skipIf(!REAL)('the voter on the real WASM, over a recorded verified election', () => {
  let runtime: Runtime;
  let key: LocalSigner;
  let built: BuiltBallot;
  let buildRequests: SignRequest[];

  const voterFor = (
    over?: (req: Seen) => Answer | undefined,
    options: { list?: string | null; signer?: WardensSigner } = {}
  ) => {
    const hub = voterHub(served(over));
    const ops: string[] = [];
    const channel = runtime.openWork();
    const signer = options.signer ? { signer: options.signer, requests: [] } : external(key);
    const ctx: VoterContext = {
      transport: new HubTransport({
        hubUrl: HUB,
        fetch: hub.fetchImpl,
        decodeApiError: wasmApiErrorDecoder(() => runtime),
      }),
      api: new ExplorerApi({ hubUrl: HUB, fetch: hub.fetchImpl }),
      work: () => ({
        operation: (run, opts) =>
          channel.operation(
            lease =>
              run({
                signal: lease.signal,
                call: ((op, args, callOptions) => {
                  ops.push(op);
                  return lease.call(op, args, callOptions);
                }) as Lease['call'],
                free: handle => lease.free(handle),
              }),
            opts
          ),
      }),
      call: (op, args) => runtime.call(op, args),
      signer: signer.signer,
      trustedWardens: options.list === null ? undefined : (options.list ?? VERIFIED.trusted),
      clock: () => NOW,
      logger: silentLogger,
      retry: { attempts: 2, backoffMs: 1 },
      submitMs: 10_000,
      requireInit: () => undefined,
    };
    return { voter: new VoterService(ctx), hub, ops, requests: signer.requests };
  };

  const BALLOT: BallotConfig = { electionId: VERIFIED.electionId, votes: [1, 0], weight: 1 };

  beforeAll(async () => {
    runtime = createRuntime({
      wasm: REAL_WASM,
      workerFactory: () => new Worker(REAL_WORKER),
    }) as Runtime;
    key = await LocalSigner.generate({ runtime });
    const env = voterFor();
    built = await env.voter.buildBallot(BALLOT);
    buildRequests = env.requests;
  }, 120_000);

  afterAll(async () => {
    await key?.destroy();
    await runtime?.destroy();
  });

  it('builds and proves a verified ballot in the work worker, signed by an external signer', async () => {
    expect(built.proofBytes).toBeGreaterThan(0);
    expect(built).toMatchObject({
      electionId: VERIFIED.electionId,
      castAt: NOW,
      weight: 1n,
      voterId: await publicKeyToVoterId(await key.getPublicKey(), { runtime }),
      receipt: {
        electionId: VERIFIED.electionId,
        pkgDigest: built.pkgDigest,
        paramsHex: VERIFIED.paramsHex,
      },
    });
    expect(buildRequests).toHaveLength(1);
    const info = await checkSignRequest(buildRequests[0], { runtime });
    expect(info).toMatchObject({ purpose: 'ballot', pkgDigest: built.pkgDigest, castAt: NOW });
    const again = await parseBuiltBallot(serializeBuiltBallot(built), { runtime });
    expect(again).toEqual(built);
  });

  it('follows the trust table: missing, malformed and wrong lists stop before any ballot', async () => {
    for (const [list, want] of [
      [null, { name: 'TrustAnchorError', reason: 'missing' }],
      ['not a list', { name: 'TrustAnchorError', reason: 'malformed' }],
      [WRONG_LIST, { name: 'VerificationError', reason: 'key_set' }],
    ] as const) {
      for (const call of ['buildBallot', 'castBallot', 'submitBallot'] as const) {
        const { voter, hub, ops, requests } = voterFor(undefined, { list });
        const err = await failure(
          call === 'submitBallot' ? voter.submitBallot(built) : voter[call](BALLOT)
        );
        expect(err, `${call} ${String(list)}`).toMatchObject(want);
        expect(ops.filter(op => PREPARED.includes(op))).toEqual([]);
        expect(requests).toEqual([]);
        expect(hub.count('POST', BATCHES)).toBe(0);
        if (list !== WRONG_LIST) expect(hub.seen).toEqual([]);
      }
      for (const call of ['getBallotStatus', 'watchBallotStatus', 'waitForBallotStatus'] as const) {
        const { voter } = voterFor(
          req =>
            req.path === `${electionPath}/packages/${VERIFIED.counted}`
              ? { bytes: packageStatus({ fate: 'logged', batchNo: 1, position: 0 }) }
              : undefined,
          { list }
        );
        const err = await failure(
          call === 'watchBallotStatus'
            ? voter.watchBallotStatus(VERIFIED.electionId, VERIFIED.counted).next()
            : voter[call](VERIFIED.electionId, VERIFIED.counted)
        );
        expect(err, `${call} ${String(list)}`).toMatchObject(want);
      }
    }
  });

  it('stops before ballot_prepare on a tampered organizer signature, policy or census', async () => {
    const sigByte = VERIFIED.organizerSigAt + 3308;
    const election = VERIFIED.routes.get(electionPath) as Uint8Array;
    const policy = VERIFIED.routes.get(`${electionPath}/policy`) as Uint8Array;
    const census = VERIFIED.routes.get(`${electionPath}/census`) as Uint8Array;
    const cases: [string, Uint8Array, BallotConfig, RegExp][] = [
      [electionPath, flip(election, sigByte), BALLOT, /^key_set$/],
      [`${electionPath}/policy`, flip(policy, policy.length >> 1), BALLOT, /^policy/],
      [`${electionPath}/census`, flip(census, 5), { ...BALLOT, weight: undefined }, /^census$/],
    ];
    for (const [path, bytes, config, reason] of cases) {
      const { voter, ops, requests, hub } = voterFor(req =>
        req.path === path ? { bytes } : undefined
      );
      const err = await failure(voter.castBallot(config));
      expect(err, path).toBeInstanceOf(VerificationError);
      expect((err as VerificationError).reason).toMatch(reason);
      expect(ops.filter(op => PREPARED.includes(op))).toEqual([]);
      expect(requests).toEqual([]);
      expect(hub.count('POST', BATCHES)).toBe(0);
    }
    // The untampered census is checked, and this voter is not in it.
    const { voter } = voterFor();
    expect(await failure(voter.buildBallot({ ...BALLOT, weight: undefined }))).toMatchObject({
      name: 'InvalidInputError',
      reason: 'not_in_census',
    });
  });

  it('refuses another organizer or other params when pinned', async () => {
    const other = await LocalSigner.generate({ runtime });
    try {
      const { voter } = voterFor();
      expect(
        await failure(
          voter.buildBallot({ ...BALLOT, expectedOrganizerKey: await other.getPublicKey() })
        )
      ).toMatchObject({ name: 'VerificationError', reason: 'organizer_mismatch' });
      const params = VERIFIED.paramsHex;
      const otherParams = params.slice(0, -2) + (params.endsWith('00') ? '01' : '00');
      const err = await failure(voter.buildBallot({ ...BALLOT, expectedParamsHex: otherParams }));
      expect(err).toMatchObject({ name: 'VerificationError', reason: 'params_mismatch' });
    } finally {
      await other.destroy();
    }
  });

  it('names the broken ballot rule and signs nothing', async () => {
    for (const [votes, rule] of [
      [[2, 0], 'vote_range'],
      [[1, 0, 1], 'vote_count'],
    ] as const) {
      const { voter, requests } = voterFor();
      const err = await failure(voter.buildBallot({ ...BALLOT, votes }));
      expect(err).toBeInstanceOf(BallotRuleError);
      expect(err).toMatchObject({ reason: rule });
      expect(requests).toEqual([]);
    }
  });

  it('throws VerificationError for a 200 whose certificate does not verify', async () => {
    const batch = VERIFIED.routes.get(`${electionPath}/batches/0/packages`) as Uint8Array;
    const { voter, hub } = voterFor(req =>
      req.method === 'POST' ? { bytes: committedFromBatch(batch) } : undefined
    );
    const err = await failure(voter.castBallot(BALLOT));
    expect(err).toBeInstanceOf(BallotSubmissionError);
    expect(err).toMatchObject({ outcome: 'unknown', castAt: NOW, recast: false });
    expect((err as BallotSubmissionError).cause).toMatchObject({
      name: 'VerificationError',
      reason: 'certificate',
    });
    expect(hub.count('POST', BATCHES)).toBe(1);
  });

  it('recasts once at a bounded min and refuses one past end + CLOCK_SKEW unsigned', async () => {
    const min = NOW + 100;
    const behind = (m: number): Answer => ({
      status: 422,
      bytes: apiError('BatchRejected', 'behind', [{ position: 0, error: 'CastAtBehind', min: m }]),
    });
    const twice = voterFor(req => (req.method === 'POST' ? behind(min) : undefined));
    const casts: number[] = [];
    const err = await failure(
      twice.voter.castBallot(BALLOT, { onBuilt: b => void casts.push(b.castAt) })
    );
    expect(casts).toEqual([NOW, min]);
    expect(twice.requests).toHaveLength(2);
    expect(err).toMatchObject({ name: 'BallotSubmissionError', recast: true, castAt: min });
    expect((err as BallotSubmissionError).cause).toMatchObject({ reason: 'CastAtBehind', min });

    const far = VERIFIED.end + 301;
    const bounded = voterFor(req => (req.method === 'POST' ? behind(far) : undefined));
    const refused = await failure(bounded.voter.castBallot(BALLOT));
    expect(refused).toMatchObject({ name: 'BallotSubmissionError', recast: false });
    expect((refused as BallotSubmissionError).cause).toMatchObject({
      name: 'BallotError',
      reason: 'cast_at_bound',
      min: far,
    });
    expect(bounded.requests).toHaveLength(1);
  });

  it('never turns an uncertified DuplicatePackage resolution into logged', async () => {
    let posts = 0;
    const { voter } = voterFor(req => {
      if (req.method === 'POST') {
        return posts++ === 0
          ? { drop: true }
          : {
              status: 422,
              bytes: apiError('BatchRejected', '', [{ position: 0, error: 'DuplicatePackage' }]),
            };
      }
      if (req.path.startsWith(`${electionPath}/packages/`)) {
        return { bytes: packageStatus({ fate: 'logged', batchNo: 1, position: 0 }) };
      }
      return undefined;
    });
    const err = await failure(voter.castBallot(BALLOT));
    expect((err as BallotSubmissionError).cause).toMatchObject({
      name: 'VerificationError',
      reason: 'not_in_batch',
    });
  });

  it('submits a built ballot pinned to its receipt: quarantined, or refused for other params', async () => {
    const held = voterFor(req =>
      req.method === 'POST'
        ? {
            status: 422,
            bytes: apiError('BatchRejected', '', [{ position: 0, error: 'Quarantined' }]),
          }
        : undefined
    );
    expect(await held.voter.submitBallot(built)).toMatchObject({
      status: 'quarantined',
      pkgDigest: built.pkgDigest,
      receipt: built.receipt,
    });
    expect(held.requests).toEqual([]);

    const pinned = voterFor();
    const params = built.receipt.paramsHex;
    const other = {
      ...built.receipt,
      paramsHex: params.slice(0, -2) + (params.endsWith('00') ? '01' : '00'),
    };
    expect(await failure(pinned.voter.submitBallot({ ...built, receipt: other }))).toMatchObject({
      name: 'VerificationError',
      reason: 'params_mismatch',
    });
    expect(pinned.hub.count('POST', BATCHES)).toBe(0);
  });

  it('certifies a logged ballot once per batch and refuses a tampered batch', async () => {
    const counted = `${electionPath}/packages/${VERIFIED.counted}`;
    const batch1 = `${electionPath}/batches/1/packages`;
    const env = voterFor(req => {
      if (req.path === counted)
        return { bytes: packageStatus({ fate: 'logged', batchNo: 1, position: 0 }) };
      if (req.path.startsWith('/explorer/v1/'))
        return {
          json: {
            status: 'logged',
            batchNo: 1,
            castAt: '2026-12-16T10:00:00Z',
            cds: [],
            counted: true,
            excluded: false,
            nonce: '00'.repeat(32),
            position: 0,
            sizeBytes: 1,
            superseded: false,
            version: 2,
            voterId: '00'.repeat(32),
            weight: '1',
          },
        };
      return undefined;
    });
    for (let i = 0; i < 2; i++) {
      expect(await env.voter.getBallotStatus(VERIFIED.electionId, VERIFIED.counted)).toEqual({
        electionId: VERIFIED.electionId,
        pkgDigest: VERIFIED.counted,
        status: 'counted',
        batchNo: 1,
        position: 0,
        rejectedBy: null,
        certified: true,
        trust: 'hub',
      });
    }
    expect(env.hub.count('GET', batch1)).toBe(1);

    const bytes = VERIFIED.routes.get(batch1) as Uint8Array;
    const tampered = voterFor(req => {
      if (req.path === counted)
        return { bytes: packageStatus({ fate: 'logged', batchNo: 1, position: 0 }) };
      if (req.path === batch1) return { bytes: flip(bytes, 300) };
      return undefined;
    });
    const err = await failure(
      tampered.voter.getBallotStatus(VERIFIED.electionId, VERIFIED.counted)
    );
    expect(err).toBeInstanceOf(VerificationError);
    expect(err).toMatchObject({ reason: 'certificate' });

    const unlisted = voterFor(undefined, { list: null });
    expect(
      await failure(unlisted.voter.getBallotStatus(VERIFIED.electionId, VERIFIED.counted))
    ).toBeInstanceOf(TrustAnchorError);
  });
});
