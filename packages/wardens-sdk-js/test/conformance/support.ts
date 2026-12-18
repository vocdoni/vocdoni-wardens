/** Shared by the conformance suites: the Rust vectors, a real-WASM runtime, a recording signer. */
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import {
  createRuntime,
  ExplorerApi,
  silentLogger,
  type SignRequest,
  type WardensSigner,
} from '../../src';
import { HubTransport } from '../../src/hub/transport';
import type { ElectionConfig } from '../../src/organizer';
import type { PreparedJson } from '../../src/organizer/convert';
import { wasmApiErrorDecoder } from '../../src/runtime/decoders';
import type { Runtime } from '../../src/runtime/runtime';
import { VoterService } from '../../src/voter';
import type { VoterContext } from '../../src/voter/context';
import { bytesToHex, hexToBytes } from '../../src/utils/hex';
import { REAL, REAL_WASM, REAL_WORKER } from '../helpers/runtimeEnv';
import { voterHub, type Answer, type Seen } from '../helpers/voterHub';

export const SHAPES = ['stock-census', 'stock-csp', 'verified-census', 'verified-csp'] as const;
export type ShapeName = (typeof SHAPES)[number];

export interface SigningJson {
  purpose: SignRequest['purpose'];
  electionId: string;
  tag: string;
  body: string;
  message: string;
}

/** The fields of `test/fixtures/vectors/<shape>.json` the suites read. */
export interface Vector {
  shape: ShapeName;
  verified: boolean;
  csp: boolean;
  now: number;
  config: WireConfig;
  electionId: string;
  paramsHex: string;
  censusHex: string;
  policyHex: string | null;
  prepared: PreparedJson;
  infoHex: string;
  createdHex: string;
  created: { electionId: string; state: string };
  createSigning: SigningJson;
  createSignatureHex: string;
  createRequestHex: string;
  issuedAt: number;
  closeSigning: SigningJson;
  closeSignatureHex: string;
  closeRequestHex: string;
  closedHex: string;
  closed: { state: string };
  tallyDeadline: number;
  extendSigning: SigningJson;
  extendSignatureHex: string;
  extendRequestHex: string;
  extendedHex: string;
  extended: { tallyDeadline: string };
  electionState: Record<string, unknown>;
  credentials?: {
    voter: number;
    voterId: string;
    weight: string;
    signing: SigningJson;
    signatureHex: string;
    credentialHex: string;
  }[];
  ballot?: {
    castAt: string;
    weight: string;
    envelopeHex: string;
    pkgDigestHex: string;
    requestHex: string;
    queuedHex: string;
    statusHex: string;
    digestsHex: string;
    signing: SigningJson;
    submitted: { outcomes: { outcome: string; seq: number | null }[] };
    certified: { batchNo: number; position: number; logHead: string; signers: number[] };
  };
}

/** The `ElectionConfigJson` the Rust generator wrote. */
interface WireConfig {
  nu: number;
  theta: number;
  quorumQ: number;
  start: string;
  end: string;
  committee: string[];
  eligibility:
    | { type: 'census'; voters: ({ voterId: string } | { publicKey: string })[] }
    | { type: 'csp'; maxVoters: number };
  ballot:
    | { type: 'stock'; numFields: number; maxValue: string }
    | { type: 'verified'; maxWeight: string; mode: Record<string, string | number | boolean> };
}

export interface Common {
  trustedList: string;
  organizerSeedHex: string;
  organizerPkHex: string;
  cspSeedHex: string;
  cspPkHex: string;
  voters: { seedHex: string; pkHex: string; voterId: string }[];
  signature: { tag: string; bodyHex: string; signatureHex: string; messageHex: string };
  versions: Record<string, unknown> & { routes: Record<string, string> };
  apiErrors: { hex: string; decoded: { code: string; detail: string } }[];
  packageStatuses: { hex: string; decoded: unknown }[];
  result: { hex: string; decoded: unknown };
  resultFailed: { hex: string; decoded: unknown };
  wardens: { hex: string; decoded: unknown };
  receiptRejected: { json: string; kind: string };
}

const read = <T>(name: string): T =>
  JSON.parse(
    readFileSync(
      fileURLToPath(new URL(`../fixtures/vectors/${name}.json`, import.meta.url)),
      'utf8'
    )
  ) as T;

export const common = (): Common => read<Common>('common');
export const vector = (shape: ShapeName): Vector => read<Vector>(shape);

/** The generator's config as the SDK's `ElectionConfig` (the same content, typed values). */
export const electionConfigOf = (v: Vector, cspPublicKey: string): ElectionConfig => {
  const c = v.config;
  const ballot: ElectionConfig['ballot'] =
    c.ballot.type === 'stock'
      ? { type: 'stock', numFields: c.ballot.numFields, maxValue: BigInt(c.ballot.maxValue) }
      : {
          type: 'verified',
          maxWeight: BigInt(c.ballot.maxWeight),
          mode: {
            numFields: Number(c.ballot.mode.numFields),
            minValue: BigInt(c.ballot.mode.minValue as string),
            maxValue: BigInt(c.ballot.mode.maxValue as string),
            uniqueValues: c.ballot.mode.uniqueValues as boolean,
            costExponent: Number(c.ballot.mode.costExponent),
            maxValueSum: BigInt(c.ballot.mode.maxValueSum as string),
            minValueSum: BigInt(c.ballot.mode.minValueSum as string),
            costFromWeight: c.ballot.mode.costFromWeight as boolean,
            weighted: c.ballot.mode.weighted as boolean,
          },
        };
  return {
    nu: c.nu,
    theta: c.theta,
    quorumQ: c.quorumQ,
    committee: c.committee,
    start: Number(c.start),
    end: Number(c.end),
    eligibility:
      c.eligibility.type === 'csp'
        ? { type: 'csp', cspPublicKey, maxVoters: c.eligibility.maxVoters }
        : {
            type: 'census',
            voters: c.eligibility.voters.map((voter, i) => ({
              ...voter,
              weight: BigInt(v.verified ? 4 - i : 1),
            })),
          },
    ballot,
  };
};

/** A runtime on the shipped wasm and the bundled worker; the suites fail without a build. */
export const realRuntime = (): Runtime => {
  if (!REAL) throw new Error('wasm/ is not built: run scripts/sdk-wasm-build.sh');
  return createRuntime({
    wasm: REAL_WASM,
    workerFactory: () => new Worker(REAL_WORKER),
  }) as Runtime;
};

/** A signer that returns `answer(request)` and keeps every request it was asked to sign. */
export const answeringSigner = (publicKeyHex: string, answer: (request: SignRequest) => string) => {
  const requests: SignRequest[] = [];
  const signer: WardensSigner = {
    algorithm: 'ML-DSA-65',
    getPublicKey: () => Promise.resolve(hexToBytes(publicKeyHex)),
    sign: request => {
      requests.push(request);
      return Promise.resolve(hexToBytes(answer(request)));
    },
  };
  return { signer, requests };
};

/** What a request carries, in the vector's `signing` form. */
export const signingOf = (r: SignRequest): Omit<SigningJson, 'purpose'> & { purpose: string } => ({
  purpose: r.purpose,
  electionId: r.electionId,
  tag: r.tag,
  body: bytesToHex(r.body),
  message: bytesToHex(r.message),
});

/** The vector's `signing` without the fields the request does not carry. */
export const expectedSigning = (s: SigningJson) => ({
  purpose: s.purpose,
  electionId: s.electionId,
  tag: s.tag,
  body: s.body,
  message: s.message,
});

export const HUB = 'http://hub.test:8700';

/** A voter on the real WASM over a fake hub; `seen` lists every request it sent. */
export const voterOn = (
  runtime: Runtime,
  trustedList: string,
  signer: WardensSigner,
  clock: number,
  handler: (req: Seen) => Answer
) => {
  const hub = voterHub(handler);
  const channel = runtime.openWork();
  const ctx: VoterContext = {
    transport: new HubTransport({
      hubUrl: HUB,
      fetch: hub.fetchImpl,
      decodeApiError: wasmApiErrorDecoder(() => runtime),
    }),
    api: new ExplorerApi({ hubUrl: HUB, fetch: hub.fetchImpl }),
    work: () => channel,
    call: (op, args) => runtime.call(op, args),
    signer,
    trustedWardens: trustedList,
    clock: () => clock,
    logger: silentLogger,
    retry: { attempts: 2, backoffMs: 1 },
    submitMs: 60_000,
    requireInit: () => undefined,
  };
  return { voter: new VoterService(ctx), seen: hub.seen, close: () => channel.close() };
};
