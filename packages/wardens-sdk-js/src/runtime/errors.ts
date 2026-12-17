import {
  ElectionNotReadyError,
  HubDecodeError,
  InvalidInputError,
  SignerError,
  TrustAnchorError,
  VerificationError,
  WasmError,
  type SignerErrorReason,
  type TrustAnchorReason,
  type WardensError,
} from '../errors';
import type { ErrorPayload, WasmErrorObject } from './protocol';

const TRUST_REASONS: readonly TrustAnchorReason[] = ['missing', 'malformed', 'empty'];
const SIGNER_REASONS: readonly SignerErrorReason[] = [
  'missing',
  'bad_public_key',
  'bad_signature',
  'bad_request',
  'not_extractable',
  'destroyed',
  'rejected',
];

const oneOf = <T extends string>(value: string, allowed: readonly T[], fallback: T): T =>
  (allowed as readonly string[]).includes(value) ? (value as T) : fallback;

/**
 * The SDK error of an export's error object, by its `kind` (SDK spec §8). `detail` is text the
 * crate wrote and is kept as the message; `route` names the hub route of a decoder's bytes.
 */
export const fromWasmErrorObject = (error: WasmErrorObject, route = 'wasm'): WardensError => {
  const detail = error.detail ?? error.reason;
  switch (error.kind) {
    case 'invalidInput':
      return new InvalidInputError(error.reason, detail);
    case 'trustAnchor':
      return new TrustAnchorError(oneOf(error.reason, TRUST_REASONS, 'malformed'), detail);
    case 'signer':
      return new SignerError(oneOf(error.reason, SIGNER_REASONS, 'rejected'), detail);
    case 'hubDecode':
      return new HubDecodeError(route, detail);
    case 'verification':
      return new VerificationError(error.reason, detail);
    case 'electionNotReady':
      return new ElectionNotReadyError(error.reason === 'policy' ? 'policy' : 'key_set');
    default:
      return new WasmError('worker', `the WASM module failed: ${error.kind} ${error.reason}`);
  }
};

/** The error a failed call rejects with: a trap is `WasmError` `trap`, never parsed further. */
export const fromPayload = (payload: ErrorPayload, route?: string): WardensError => {
  switch (payload.type) {
    case 'wasm':
      return fromWasmErrorObject(payload.value, route);
    case 'trap':
      return new WasmError('trap', `the WASM instance trapped (${payload.message})`);
    default:
      return new WasmError('worker', payload.message);
  }
};
