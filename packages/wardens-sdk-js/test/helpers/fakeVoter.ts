import { ExplorerApi } from '../../src/api/ExplorerApi';
import { BallotError } from '../../src/errors';
import type { Sleep } from '../../src/hub/http';
import { HubTransport, type DecodedApiError } from '../../src/hub/transport';
import type { SignRequest, WardensSigner } from '../../src/keys/types';
import type { OpArgs, OpName } from '../../src/runtime/ops';
import type { HandleRef } from '../../src/runtime/protocol';
import type { Lease } from '../../src/runtime/work';
import type { VoterContext } from '../../src/voter/context';
import { recordingLogger } from './fakeHub';
import { recordingSleep, voterHub, type Answer, type Seen } from './voterHub';

export const HUB = 'http://hub.test:8700';
export const EID = 'e1'.repeat(32);
export const VOTER_ID = 'a7'.repeat(32);
export const PARAMS_HEX = '05' + 'e1'.repeat(32);
export const START = 1_000;
export const END = 2_000;
export const SKEW = 300;
export const LIST = `${'11'.repeat(32)} warden-1`;

/** The package digest the fake gives a ballot cast at `castAt`. */
export const digestAt = (castAt: bigint | number) => BigInt(castAt).toString(16).padStart(64, '0');

export const ref = <T extends string>(type: T): HandleRef<T> => ({ handle: `h-${type}`, type });

type FakeOps = { [K in OpName]?: (...args: OpArgs<K>) => unknown };

export interface FakeElection {
  verified?: boolean;
  csp?: boolean;
}

/**
 * The voter ops of a stock census election in plain JS: `cast_at` bounds a recast as the WASM
 * does, a ballot's digest is its `cast_at`, and each check can be replaced by a test.
 */
export const fakeOps = (election: FakeElection = {}, log: string[] = []) => {
  let castAt = 0n;
  const ops: FakeOps = {
    trusted_parse: () => ref('TrustedSet'),
    keyset_open: () => ref('KeySet'),
    'KeySet.describe': () =>
      JSON.stringify({
        electionId: EID,
        paramsHex: PARAMS_HEX,
        verified: election.verified ?? false,
        csp: election.csp ?? false,
        keySetDigest: '00'.repeat(32),
      }),
    policy_open: () => ref('Policy'),
    census_weight: () => 1n,
    credential_open: () => 1n,
    voter_id: () => VOTER_ID,
    cast_at: (_keys, now, min) => {
      const clamp = now < BigInt(START) ? BigInt(START) : now > BigInt(END) ? BigInt(END) : now;
      if (min === null) return clamp;
      if (min > BigInt(END + SKEW) || min > now + BigInt(SKEW)) {
        throw new BallotError('cast_at_bound', { min: Number(min) });
      }
      return clamp > min ? clamp : min;
    },
    ballot_prepare: (_k, _pk, _votes, _w, at) => {
      castAt = at;
      return ref('PendingBallot');
    },
    ballot_prepare_verified: (_k, _p, _pk, _votes, _w, at) => {
      castAt = at;
      return ref('PendingBallot');
    },
    'PendingBallot.signing': () =>
      JSON.stringify({
        purpose: 'ballot',
        electionId: EID,
        tag: 'ballot',
        body: digestAt(castAt),
        message: 'ab',
        paramsHex: PARAMS_HEX,
        pkgDigest: digestAt(castAt),
        voterId: VOTER_ID,
        castAt: castAt.toString(),
        weight: '1',
        proofBytes: election.verified ? 1000 : 0,
      }),
    'PendingBallot.public_package': () => new Uint8Array([7]),
    'PendingBallot.finish': () => new TextEncoder().encode(`envelope@${castAt}`),
    envelope_describe: envelope => {
      const at = BigInt(new TextDecoder().decode(envelope).split('@')[1]);
      return JSON.stringify({
        electionId: EID,
        paramsHex: PARAMS_HEX,
        pkgDigest: digestAt(at),
        voterId: VOTER_ID,
        castAt: at.toString(),
        weight: '1',
        proofBytes: 0,
        credential: false,
      });
    },
    submit_request: (_id, envelope) => envelope,
    submit_response: (_k, envelope, response) => {
      const at = BigInt(new TextDecoder().decode(envelope).split('@')[1]);
      const r = JSON.parse(new TextDecoder().decode(response)) as { batchNo: number };
      return JSON.stringify({
        pkgDigest: digestAt(at),
        batchNo: r.batchNo,
        logHead: 'cc'.repeat(32),
        signers: [1, 2],
      });
    },
    decode_package_status: bytes => new TextDecoder().decode(bytes),
    batch_certified: () =>
      JSON.stringify({ batchNo: 3, position: 0, logHead: 'dd'.repeat(32), signers: [1, 2] }),
  };
  const run = (op: OpName, args: unknown[]): Promise<unknown> => {
    log.push(op);
    const fn = ops[op] as ((...a: unknown[]) => unknown) | undefined;
    if (!fn) return Promise.reject(new Error(`the fake has no op ${op}`));
    try {
      return Promise.resolve(fn(...args));
    } catch (err) {
      return Promise.reject(err);
    }
  };
  return { ops, run, log };
};

/** A work channel whose lease calls the fake ops; an abort rejects at once, as in worker mode. */
export const fakeWork = (run: (op: OpName, args: unknown[]) => Promise<unknown>) => ({
  operations: 0,
  operation<T>(work: (lease: Lease) => Promise<T>, options: { signal?: AbortSignal } = {}) {
    this.operations++;
    const { signal } = options;
    signal?.throwIfAborted();
    const stopper = new AbortController();
    const lease: Lease = {
      signal: stopper.signal,
      call: (async (op: OpName, args: unknown[]) => {
        stopper.signal.throwIfAborted();
        const value = await run(op, args);
        stopper.signal.throwIfAborted();
        return value;
      }) as Lease['call'],
      free: () => Promise.resolve(),
    };
    const running = work(lease);
    if (!signal) return running;
    return new Promise<T>((resolve, reject) => {
      const onAbort = () => {
        stopper.abort(signal.reason);
        reject(signal.reason);
      };
      signal.addEventListener('abort', onAbort, { once: true });
      running.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
    });
  },
});

/** An external signer double: a fixed key; every request it signs is kept. */
export const signerDouble = (sign?: (request: SignRequest) => Promise<Uint8Array>) => {
  const requests: SignRequest[] = [];
  const signer: WardensSigner = {
    algorithm: 'ML-DSA-65',
    getPublicKey: () => Promise.resolve(new Uint8Array(1952).fill(9)),
    sign: request => {
      requests.push(request);
      return sign ? sign(request) : Promise.resolve(new Uint8Array(3309).fill(5));
    },
  };
  return { signer, requests };
};

/** The JSON stand-in of a postcard `ApiError` the fake hub answers with. */
export const apiErrorJson = (
  status: number,
  code: DecodedApiError['code'],
  batchErrors: DecodedApiError['batchErrors'] = [],
  detail = 'hub detail'
): Answer => ({ status, json: { code, detail, batchErrors } });

const decodeJsonApiError = (body: Uint8Array): DecodedApiError | null => {
  try {
    const value = JSON.parse(new TextDecoder().decode(body)) as Partial<DecodedApiError>;
    return typeof value.code === 'string' ? (value as DecodedApiError) : null;
  } catch {
    return null;
  }
};

export interface FakeVoterOptions {
  election?: FakeElection;
  trustedWardens?: string | null;
  clock?: () => number;
  sleep?: Sleep;
  jitter?: () => number;
  nowMs?: () => number;
  signer?: WardensSigner | null;
  retry?: { attempts: number; backoffMs: number };
}

/** A voter context over the fake ops and a fake hub answering `handler`. */
export const fakeVoter = (
  handler: (req: Seen) => Answer | Promise<Answer>,
  options: FakeVoterOptions = {}
) => {
  const hub = voterHub(handler);
  const fake = fakeOps(options.election);
  const work = fakeWork(fake.run);
  const logs = recordingLogger();
  const waits = recordingSleep();
  const double = signerDouble();
  const ctx: VoterContext = {
    transport: new HubTransport({
      hubUrl: HUB,
      fetch: hub.fetchImpl,
      decodeApiError: decodeJsonApiError,
      logger: logs.logger,
      sleep: options.sleep ?? waits.sleep,
    }),
    api: new ExplorerApi({ hubUrl: HUB, fetch: hub.fetchImpl, logger: logs.logger }),
    work: () => work,
    call: ((op: OpName, args: unknown[]) => fake.run(op, args)) as VoterContext['call'],
    signer: options.signer === null ? undefined : (options.signer ?? double.signer),
    trustedWardens: options.trustedWardens === null ? undefined : (options.trustedWardens ?? LIST),
    clock: options.clock ?? (() => 1_500),
    logger: logs.logger,
    retry: options.retry ?? { attempts: 16, backoffMs: 250 },
    submitMs: 120_000,
    requireInit: () => undefined,
    sleep: options.sleep ?? waits.sleep,
    jitter: options.jitter ?? (() => 0),
    nowMs: options.nowMs,
  };
  return { ctx, hub, fake, work, logs, waits, double };
};
