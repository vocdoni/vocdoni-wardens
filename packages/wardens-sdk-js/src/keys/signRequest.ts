import { ConfigError, SignerError } from '../errors';
import { defaultRuntime, runtimeOf } from '../runtime/create';
import type { Runtime } from '../runtime/runtime';
import type { WardensRuntime } from '../runtime/types';
import type { UnixSeconds } from '../types';
import { hexToBytes, isId, normalizeId } from '../utils/hex';
import type { SignPurpose, SignRequest, SignRequestInfo } from './types';

const PURPOSES: readonly SignPurpose[] = [
  'create-election',
  'close-election',
  'extend-tally-deadline',
  'csp-credential',
  'ballot',
  'gate-invitations',
];

/** The arguments of `sign_request_check` and `SecretKey.sign_request`, after it. */
export type EncodedSignRequest = [
  requestJson: string,
  body: Uint8Array,
  message: Uint8Array,
  publicPackage: Uint8Array | null,
  params: Uint8Array | null,
];

/** `SignRequestInfoJson`: u64 values as decimal strings. */
interface SignRequestInfoJson {
  purpose: SignPurpose;
  electionId: string;
  issuedAt?: string;
  tallyDeadline?: string;
  voterId?: string;
  weight?: string;
  castAt?: string;
  pkgDigest?: string;
}

const badRequest = (message: string) => new SignerError('bad_request', message);

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

/** The runtime of a helper's `options.runtime`, or the shared default one. */
export const runtimeOption = (options: unknown): Runtime => {
  if (options === undefined) return defaultRuntime();
  if (!isObject(options)) throw new ConfigError('options must be an object');
  const { runtime } = options as { runtime?: WardensRuntime };
  return runtime === undefined ? defaultRuntime() : runtimeOf(runtime);
};

/**
 * Checks the request's shape and types; the meaning of its bytes is checked in WASM. Only the
 * ballot purpose carries a package and params: on any other they are refused.
 */
export const encodeSignRequest = (request: SignRequest): EncodedSignRequest => {
  if (!isObject(request)) throw badRequest('a sign request is an object');
  const { purpose, electionId, tag, body, message } = request as Record<string, unknown>;
  const { publicPackage, paramsHex } = request as Record<string, unknown>;
  if (typeof purpose !== 'string' || !(PURPOSES as readonly string[]).includes(purpose)) {
    throw badRequest('unknown purpose');
  }
  if (typeof electionId !== 'string' || !isId(electionId)) {
    throw badRequest('electionId is not a 32-byte id in hex');
  }
  if (typeof tag !== 'string') throw badRequest('tag is not a string');
  if (!(body instanceof Uint8Array)) throw badRequest('body is not a Uint8Array');
  if (!(message instanceof Uint8Array)) throw badRequest('message is not a Uint8Array');

  let pkg: Uint8Array | null = null;
  let params: Uint8Array | null = null;
  if (purpose === 'ballot') {
    if (!(publicPackage instanceof Uint8Array)) {
      throw badRequest('a ballot request needs its public package');
    }
    if (typeof paramsHex !== 'string') throw badRequest('a ballot request needs its params');
    try {
      params = hexToBytes(paramsHex, 'paramsHex');
    } catch {
      throw badRequest('paramsHex is not hex');
    }
    pkg = publicPackage;
  } else if (publicPackage !== undefined || paramsHex !== undefined) {
    throw badRequest('only a ballot request carries a package and params');
  }
  const json = JSON.stringify({ purpose, electionId: normalizeId(electionId), tag });
  return [json, body, message, pkg, params];
};

// A signed time a number cannot hold exactly is refused rather than shown rounded.
const seconds = (value: string | undefined, what: string): UnixSeconds | undefined => {
  if (value === undefined) return undefined;
  const n = BigInt(value);
  if (n > BigInt(Number.MAX_SAFE_INTEGER)) throw badRequest(`${what} is beyond 2^53 - 1 seconds`);
  return Number(n);
};

/** The WASM check of an encoded request, on the runtime's untrusted-input instance. */
export const checkEncoded = async (
  runtime: Runtime,
  encoded: EncodedSignRequest
): Promise<SignRequestInfo> => {
  const raw = JSON.parse(await runtime.call('sign_request_check', encoded)) as SignRequestInfoJson;
  const info: SignRequestInfo = { purpose: raw.purpose, electionId: raw.electionId };
  const issuedAt = seconds(raw.issuedAt, 'issuedAt');
  const tallyDeadline = seconds(raw.tallyDeadline, 'tallyDeadline');
  const castAt = seconds(raw.castAt, 'castAt');
  if (issuedAt !== undefined) info.issuedAt = issuedAt;
  if (tallyDeadline !== undefined) info.tallyDeadline = tallyDeadline;
  if (raw.voterId !== undefined) info.voterId = raw.voterId;
  if (raw.weight !== undefined) info.weight = BigInt(raw.weight);
  if (castAt !== undefined) info.castAt = castAt;
  if (raw.pkgDigest !== undefined) info.pkgDigest = raw.pkgDigest;
  return info;
};

/**
 * The signer contract of SDK spec §2, for signer implementers: the tag is the purpose's, the
 * message is `signing_message(tag, body)`, and the body decodes for the purpose and the election
 * (a ballot's against its public package and params). Throws `SignerError` `bad_request`.
 */
export const checkSignRequest = async (
  request: SignRequest,
  options?: { runtime?: WardensRuntime }
): Promise<SignRequestInfo> => {
  const runtime = runtimeOption(options);
  return await checkEncoded(runtime, encodeSignRequest(request));
};
