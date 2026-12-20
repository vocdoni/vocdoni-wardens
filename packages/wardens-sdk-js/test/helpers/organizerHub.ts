/**
 * A postcard hub for the organizer tests: the answers of the `/v1` write routes, election infos
 * built from a captured `CreateElection` body, and an organizer wired to the real WASM.
 */
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import {
  HUB_ERROR_CODES,
  LocalSigner,
  createRuntime,
  type HubErrorCode,
  type SignRequest,
  type WardensSigner,
} from '../../src';
import { HubTransport } from '../../src/hub/transport';
import {
  Organizer,
  type ElectionConfig,
  type OrganizerContext,
  type PreparedElection,
} from '../../src/organizer';
import { wasmApiErrorDecoder } from '../../src/runtime/decoders';
import type { Runtime } from '../../src/runtime/runtime';
import type { WorkChannel } from '../../src/runtime/work';
import { bytesToHex, hexToBytes } from '../../src/utils/hex';
import type { Report } from '../../src/verifier/types';
import { protocolHash } from './blake3';
import { recordingLogger } from './fakeHub';
import { REAL_WASM, REAL_WORKER } from './runtimeEnv';
import { concat } from './signRequests';

export const HUB = 'http://hub.test:8700';
export const SIG_BYTES = 3309;

export const realRuntime = () =>
  createRuntime({ wasm: REAL_WASM, workerFactory: () => new Worker(REAL_WORKER) }) as Runtime;

// ---------------------------------------------------------------- postcard

export const varint = (n: number | bigint): Uint8Array => {
  let v = BigInt(n);
  const out: number[] = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return new Uint8Array(out);
};

const str = (s: string) => {
  const b = new TextEncoder().encode(s);
  return concat(varint(b.length), b);
};

export type HubState =
  | 'key_ceremony'
  | 'ready'
  | 'closing'
  | 'tallying'
  | 'finished'
  | 'ceremony_timeout'
  | 'tally_timeout'
  | 'inconsistent';

const STATES: HubState[] = ['key_ceremony', 'ready', 'closing', 'tallying', 'finished'];
const FAILURES: HubState[] = ['ceremony_timeout', 'tally_timeout', 'inconsistent'];

/** `ElectionState`; the failure kinds are `Failed(reason)`. */
export const stateBytes = (s: HubState): Uint8Array =>
  STATES.includes(s) ? varint(STATES.indexOf(s)) : concat([5], varint(FAILURES.indexOf(s)));

export const apiError = (code: HubErrorCode, detail = '') =>
  concat(varint(HUB_ERROR_CODES.indexOf(code)), str(detail), varint(0));

export const createResponse = (id: Uint8Array, state: HubState = 'key_ceremony') =>
  concat(id, stateBytes(state));

/** `ResultResponse` without a result: a state that is not terminal yet. */
export const pendingResult = (state: HubState) => concat(stateBytes(state), [0], [0], [0]);

export interface FakeWarden {
  pk: Uint8Array;
  name: string;
  connected: boolean;
}

export const wardenId = (pk: Uint8Array) => protocolHash('warden-id', pk);

export const wardensResponse = (wardens: FakeWarden[]) =>
  concat(
    varint(wardens.length),
    ...wardens.map(w =>
      concat(wardenId(w.pk), varint(w.pk.length), w.pk, str(w.name), [w.connected ? 1 : 0])
    )
  );

const readVarint = (b: Uint8Array, at: number): [number, number] => {
  let r = 0;
  for (let s = 0, i = at; i < b.length && s < 28; s += 7, i++) {
    r |= (b[i] & 0x7f) << s;
    if (b[i] < 0x80) return [r, i + 1 - at];
  }
  return [-1, 0];
};

const POLICY_VERSION = 3;

/**
 * The ballot policy that ends a `CreateElection` body (`varint(len) || policy`), found by its
 * own shape: the policy's version, then canonical params whose version, id and nonce (65 bytes,
 * the same in both encodings) are the ones the body starts with. `null` when it has none.
 */
export const policyOfBody = (body: Uint8Array): Uint8Array | null => {
  for (let len = 1; len <= 8192 && len < body.length; len++) {
    const at = body.length - len;
    const head = varint(len);
    if (!head.every((x, i) => body[at - head.length + i] === x)) continue;
    const policy = body.subarray(at);
    if (policy[0] !== POLICY_VERSION) continue;
    const [k, n] = readVarint(policy, 1);
    if (k <= 65 || 1 + n + k > policy.length) continue;
    const head65 = policy.subarray(1 + n, 1 + n + 65);
    if (head65.every((x, i) => body[i] === x)) return new Uint8Array(policy);
  }
  return null;
};

/** A `CreateElection` body without the policy that ends it. */
export const withoutPolicy = (body: Uint8Array): Uint8Array => {
  const policy = policyOfBody(body);
  return policy
    ? body.subarray(0, body.length - policy.length - varint(policy.length).length)
    : body;
};

/**
 * `GET /v1/elections/{id}` of the election a `CreateElection` body created: its params and
 * organizer signature, with no key set yet.
 */
export const electionInfo = (
  body: Uint8Array,
  censusLength: number,
  state: HubState = 'key_ceremony'
) => {
  const createBody = withoutPolicy(body);
  const sigAt = createBody.length - SIG_BYTES;
  const params = createBody.subarray(0, sigAt - varint(SIG_BYTES).length - censusLength);
  return concat(
    params,
    varint(SIG_BYTES),
    createBody.subarray(sigAt),
    stateBytes(state),
    [0],
    varint(0),
    [0],
    [0]
  );
};

/** The election id a `CreateElection` body names. */
export const idOfBody = (body: Uint8Array) => body.subarray(1, 33);

// ---------------------------------------------------------------- the recorded verified election

const transcriptPath = fileURLToPath(
  new URL('../../../../crates/wardens-sdk-wasm/tests/fixtures/verified.transcript', import.meta.url)
);
const metaPath = transcriptPath.replace(/\.transcript$/, '.json');

/** The routes of the recorded verified election (`wardens_sdk::Transcript`, postcard). */
export const verifiedFixture = () => {
  const b = readFileSync(transcriptPath);
  let i = 1;
  const read = () => {
    let r = 0n;
    for (let s = 0n; ; s += 7n) {
      const x = b[i++];
      r |= BigInt(x & 0x7f) << s;
      if (x < 0x80) return Number(r);
    }
  };
  const routes = new Map<string, Uint8Array>();
  for (let n = read(); n > 0; n--) {
    const keyLength = read();
    const key = b.subarray(i, i + keyLength);
    i += keyLength;
    read();
    const len = read();
    routes.set(new TextDecoder().decode(key), new Uint8Array(b.subarray(i, i + len)));
    i += len;
  }
  const meta = JSON.parse(readFileSync(metaPath, 'utf8')) as {
    electionId: string;
    paramsHex: string;
    tally: string[];
    trusted: string;
  };
  return { routes, ...meta };
};

// ---------------------------------------------------------------- the fake hub

export interface HubRequest {
  method: string;
  path: string;
  body: Uint8Array;
  headers: Headers;
}
export type HubAnswer =
  { status?: number; body?: Uint8Array; headers?: Record<string, string> } | 'drop' | 'hang';
export type HubHandler = (req: HubRequest) => HubAnswer | Promise<HubAnswer>;

/** A `fetch` over `handler`. `drop` fails as a lost connection; `hang` waits for the abort. */
export const fakeHub = (handler: HubHandler) => {
  const requests: HubRequest[] = [];
  let pending = 0;
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = init?.body ? new Uint8Array(init.body as Uint8Array) : new Uint8Array(0);
    const req = {
      method: init?.method ?? 'GET',
      path: url.pathname,
      body,
      headers: new Headers(init?.headers),
    };
    requests.push(req);
    pending++;
    try {
      const answer = await handler(req);
      if (answer === 'drop') throw new TypeError('fetch failed');
      if (answer === 'hang') {
        await new Promise((_, reject) => {
          const signal = init?.signal;
          signal?.addEventListener('abort', () => reject(signal.reason), { once: true });
        });
      }
      const a = answer as Exclude<HubAnswer, 'drop' | 'hang'>;
      return new Response((a.body ?? new Uint8Array(0)) as BodyInit, {
        status: a.status ?? 200,
        headers: { 'content-type': 'application/octet-stream', ...a.headers },
      });
    } finally {
      pending--;
    }
  }) as typeof fetch;
  return {
    fetchImpl,
    requests,
    pending: () => pending,
    posts: () => requests.filter(r => r.method === 'POST'),
  };
};

/** Milliseconds that advance only when the organizer sleeps; `hold` keeps a sleep until an abort. */
export const fakeTime = () => {
  const state = { ms: 0, sleeps: [] as number[], hold: (_ms: number) => false };
  const sleep = (ms: number, signal?: AbortSignal): Promise<void> => {
    if (signal?.aborted) return Promise.reject(signal.reason);
    state.sleeps.push(ms);
    if (state.hold(ms)) {
      return new Promise((_, reject) => {
        signal?.addEventListener('abort', () => reject(signal.reason), { once: true });
      });
    }
    state.ms += ms;
    return Promise.resolve();
  };
  return { state, sleep, now: () => state.ms };
};

// ---------------------------------------------------------------- the organizer under test

export const NOW = Math.floor(Date.now() / 1000);

/** Five trusted wardens; the committee is the first three. */
export const wardenSet = () => {
  const wardens = [0, 1, 2, 3, 4].map(i => ({
    pk: new Uint8Array(randomBytes(32)),
    name: `warden-${i}`,
    connected: true,
  }));
  const list = wardens.map(w => `${bytesToHex(w.pk)} ${w.name}`).join('\n');
  const committee = wardens.slice(0, 3).map(w => bytesToHex(wardenId(w.pk)));
  return { wardens, list, committee };
};

export const MODE = {
  numFields: 3,
  minValue: 0n,
  maxValue: 5n,
  uniqueValues: false,
  costExponent: 1,
  maxValueSum: 15n,
  minValueSum: 0n,
  costFromWeight: false,
  weighted: true,
};

export type Shape = 'census' | 'csp';
export const SHAPES: Shape[] = ['census', 'csp'];

export const electionConfig = (
  shape: Shape,
  committee: readonly string[] | undefined,
  cspPublicKey: Uint8Array,
  start = NOW
): ElectionConfig => {
  return {
    nu: 3,
    theta: 2,
    quorumQ: 2,
    committee,
    start,
    end: start + 600,
    eligibility: shape.endsWith('csp')
      ? { type: 'csp', cspPublicKey, maxVoters: 8 }
      : {
          type: 'census',
          voters: [1, 2, 3, 4].map(i => ({
            voterId: bytesToHex(randomBytes(32)),
            weight: i,
          })),
        },
    ballot: { mode: MODE, maxWeight: 4n },
  };
};

/** A signer the test watches: every request it is asked to sign, and an optional gate. */
export const watchedSigner = (inner: WardensSigner, events: string[] = []) => {
  const requests: SignRequest[] = [];
  const control = {
    before: (_req: SignRequest): Promise<void> => Promise.resolve(),
    after: (sig: Uint8Array) => sig,
  };
  const signer: WardensSigner = {
    algorithm: 'ML-DSA-65',
    getPublicKey: () => inner.getPublicKey(),
    sign: async req => {
      requests.push(req);
      events.push(`sign:${req.purpose}`);
      await control.before(req);
      return control.after(await inner.sign(req));
    },
  };
  return { signer, requests, control };
};

export interface Harness {
  organizer: Organizer;
  ctx: OrganizerContext;
  hub: ReturnType<typeof fakeHub>;
  time: ReturnType<typeof fakeTime>;
  log: ReturnType<typeof recordingLogger>;
  work: WorkChannel;
  verifyCalls: unknown[];
}

export interface HarnessOptions {
  runtime: Runtime;
  handler: HubHandler;
  signer?: WardensSigner;
  list?: string;
  clock?: () => number;
  report?: Report;
  attempts?: number;
}

export const harness = (o: HarnessOptions): Harness => {
  const time = fakeTime();
  const hub = fakeHub(o.handler);
  const log = recordingLogger();
  const work = o.runtime.openWork();
  const transport = new HubTransport({
    hubUrl: HUB,
    fetch: hub.fetchImpl,
    logger: log.logger,
    decodeApiError: wasmApiErrorDecoder(() => o.runtime),
    sleep: time.sleep,
    jitter: () => 0,
  });
  const verifyCalls: unknown[] = [];
  const ctx: OrganizerContext = {
    requireInit: () => undefined,
    trustedWardens: () => o.list,
    signer: () => o.signer,
    clock: o.clock ?? (() => NOW),
    logger: log.logger,
    transport: () => transport,
    work: () => work,
    retry: { attempts: o.attempts ?? 16, backoffMs: 250 },
    verifyElection: (id, options) => {
      verifyCalls.push({ id, options });
      if (!o.report) throw new Error('no report scripted');
      return Promise.resolve(o.report);
    },
    sleep: time.sleep,
    jitter: () => 0,
    now: time.now,
  };
  return { organizer: new Organizer(ctx), ctx, hub, time, log, work, verifyCalls };
};

/**
 * A hub that creates elections: it answers the create POST, then serves the election's info
 * and the policy the POST carried. `script` may answer a request first.
 */
export const creatingHub = (script?: (req: HubRequest) => HubAnswer | undefined) => {
  const state = {
    policies: new Map<string, Uint8Array>(),
    created: undefined as { body: Uint8Array; id: string } | undefined,
    censusLength: 0,
    electionState: 'key_ceremony' as HubState,
    wardens: undefined as FakeWarden[] | undefined,
  };
  const handler: HubHandler = req => {
    const scripted = script?.(req);
    if (scripted) return scripted;
    if (req.method === 'GET' && req.path === '/v1/wardens' && state.wardens) {
      return { body: wardensResponse(state.wardens) };
    }
    if (req.method === 'POST' && req.path === '/v1/elections') {
      const id = idOfBody(req.body);
      state.created ??= { body: req.body, id: bytesToHex(id) };
      const policy = policyOfBody(req.body);
      if (policy) state.policies.set(bytesToHex(id), policy);
      return { body: createResponse(id) };
    }
    const policy = /^\/v1\/elections\/([0-9a-f]{64})\/policy$/.exec(req.path);
    if (req.method === 'GET' && policy) {
      const bytes = state.policies.get(policy[1]);
      return bytes ? { body: bytes } : { status: 404, body: apiError('NotFound') };
    }
    if (req.method === 'GET' && state.created && req.path === `/v1/elections/${state.created.id}`) {
      return {
        body: electionInfo(state.created.body, state.censusLength, state.electionState),
      };
    }
    return { status: 404, body: apiError('NotFound') };
  };
  return { state, handler };
};

/** A fresh organizer key, its public key, and a CSP key. */
export const keys = async (runtime: Runtime) => {
  const signer = await LocalSigner.generate({ runtime });
  const csp = await LocalSigner.generate({ runtime });
  return { signer, publicKey: await signer.getPublicKey(), cspPublicKey: await csp.getPublicKey() };
};

/** `prepared` with one leaf changed at `path`: the snapshot must refuse it. */
export const mutate = (prepared: PreparedElection, path: string): PreparedElection => {
  const copy = structuredClone(prepared) as unknown as Record<string, unknown>;
  const parts = path.split('.');
  let at = copy;
  for (const p of parts.slice(0, -1)) at = at[p] as Record<string, unknown>;
  const leaf = parts[parts.length - 1];
  const value = at[leaf];
  at[leaf] =
    typeof value === 'bigint'
      ? value + 1n
      : typeof value === 'number'
        ? value + 1
        : typeof value === 'boolean'
          ? !value
          : typeof value === 'string' && /^[0-9a-f]+$/.test(value) && value.length > 0
            ? (value[0] === '0' ? '1' : '0') + value.slice(1)
            : `${String(value)}x`;
  return copy as unknown as PreparedElection;
};

/** Every leaf path of the draft's non-authoritative fields. */
export const redundantPaths = (prepared: PreparedElection): string[] => {
  const out: string[] = ['electionId'];
  const walk = (value: unknown, path: string) => {
    if (value !== null && typeof value === 'object' && !(value instanceof Uint8Array)) {
      for (const [k, v] of Object.entries(value)) walk(v, `${path}.${k}`);
    } else if (!(value instanceof Uint8Array)) {
      out.push(path);
    }
  };
  walk(prepared.params, 'params');
  for (const k of ['sha256', 'rulesDigest', 'policyDigest']) out.push(`policy.${k}`);
  return out;
};

export const flipped = (bytes: Uint8Array, at = bytes.length - 1) => {
  const copy = new Uint8Array(bytes);
  copy[at] ^= 1;
  return copy;
};

export { bytesToHex, hexToBytes };
