/**
 * Valid sign requests of every purpose, built from the protocol's byte layouts. Create params
 * come from the wasm glue's organizer exports; a ballot is a public package with zero commitments
 * (it parses strictly; nothing checks a public package's commitments against a proof).
 */
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { SignRequest } from '../../src';
import { bytesToHex } from '../../src/utils/hex';
import { protocolHash } from './blake3';
import { REAL } from './runtimeEnv';

export const TAGS = {
  create: 'organizer-request/create',
  close: 'organizer-request/close-at',
  extend: 'organizer-request/extend',
  credential: 'csp-credential',
  ballot: 'ballot',
} as const;

const PACKAGE_VERSION = 8;
const T0_BYTES = 10_240;

export const concat = (...parts: (Uint8Array | number[])[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};

export const u64le = (n: bigint): Uint8Array => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
};

/** `"vocdoni-wardens v1 " + tag || 0x00 || body`. */
export const signingMessage = (tag: string, body: Uint8Array): Uint8Array =>
  concat(new TextEncoder().encode(`vocdoni-wardens v1 ${tag}`), [0], body);

const request = <P extends SignRequest['purpose']>(
  purpose: P,
  electionId: Uint8Array,
  tag: string,
  body: Uint8Array
) => ({
  purpose,
  electionId: bytesToHex(electionId),
  tag,
  body,
  message: signingMessage(tag, body),
});

export const closeRequest = (id: Uint8Array, issuedAt: bigint): SignRequest =>
  request('close-election', id, TAGS.close, concat(id, u64le(issuedAt)));

export const extendRequest = (id: Uint8Array, deadline: bigint): SignRequest =>
  request('extend-tally-deadline', id, TAGS.extend, concat(id, u64le(deadline)));

export const credentialRequest = (
  id: Uint8Array,
  voterId: Uint8Array,
  weight: bigint
): SignRequest =>
  request('csp-credential', id, TAGS.credential, concat(id, voterId, u64le(weight)));

export const voterIdOf = (publicKey: Uint8Array) => protocolHash('voter-id', publicKey);

/** The public form: header, then per warden `cd_i` and a commitment of `T0 + 8 * nf` bytes. */
export const publicPackage = (
  params: Uint8Array,
  voterId: Uint8Array,
  weight: bigint,
  castAt: bigint
): Uint8Array => {
  const electionId = params.subarray(1, 33);
  const nu = params[65];
  const numFields = params[68];
  const slot = 32 + T0_BYTES + 8 * numFields;
  const header = concat(
    [PACKAGE_VERSION],
    electionId,
    voterId,
    randomBytes(32),
    u64le(weight),
    u64le(castAt)
  );
  return concat(header, new Uint8Array(nu * slot));
};

export type BallotRequest = Extract<SignRequest, { purpose: 'ballot' }>;

export const ballotRequest = (params: Uint8Array, pkg: Uint8Array): BallotRequest => ({
  ...request('ballot', params.subarray(1, 33), TAGS.ballot, protocolHash('pkg-digest', pkg)),
  purpose: 'ballot',
  publicPackage: pkg,
  paramsHex: bytesToHex(params),
});

interface OrganizerGlue {
  initSync(module: { module: WebAssembly.Module }): unknown;
  trusted_parse(text: string): { free(): void };
  election_prepare(
    config: string,
    organizerPk: Uint8Array,
    wardens: Uint8Array | undefined,
    trusted: unknown,
    now: bigint
  ): { params(): Uint8Array; free(): void };
}

let glue: Promise<OrganizerGlue> | undefined;

// The glue straight from wasm/, for exports the runtime does not serve yet (organizer ops).
const organizerGlue = (): Promise<OrganizerGlue> => {
  if (!REAL) throw new Error('wasm/ is not built');
  const real = REAL;
  glue ??= (async () => {
    const path = fileURLToPath(new URL('../../wasm/wardens_sdk_wasm.js', import.meta.url));
    const mod = (await import(/* @vite-ignore */ path)) as OrganizerGlue;
    mod.initSync({ module: new WebAssembly.Module(readFileSync(real.wasm)) });
    return mod;
  })();
  return glue;
};

/** Canonical params of a census election of `organizerPk` (two yes/no statements), open ten minutes. */
export const censusParams = async (organizerPk: Uint8Array, voterPk: Uint8Array) => {
  const wasm = await organizerGlue();
  const wardens = [1, 2, 3].map(() => randomBytes(32));
  const list = wardens.map((pk, i) => `${bytesToHex(pk)} warden-${i}`).join('\n');
  const now = Math.floor(Date.now() / 1000);
  const config = {
    nu: 3,
    theta: 2,
    quorumQ: 2,
    committee: wardens.map(pk => bytesToHex(protocolHash('warden-id', pk))),
    start: String(now),
    end: String(now + 600),
    eligibility: { type: 'census', voters: [{ publicKey: bytesToHex(voterPk) }] },
    ballot: {
      mode: {
        numFields: 2,
        minValue: '0',
        maxValue: '1',
        uniqueValues: false,
        costExponent: 1,
        maxValueSum: '2',
        minValueSum: '0',
        costFromWeight: false,
        weighted: false,
      },
      maxWeight: '1',
    },
  };
  const trusted = wasm.trusted_parse(list);
  try {
    const prepared = wasm.election_prepare(
      JSON.stringify(config),
      organizerPk,
      undefined,
      trusted,
      BigInt(now)
    );
    try {
      return prepared.params();
    } finally {
      prepared.free();
    }
  } finally {
    trusted.free();
  }
};

export const createRequest = (params: Uint8Array): SignRequest =>
  request('create-election', params.subarray(1, 33), TAGS.create, params);
