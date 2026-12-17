import {
  BallotError,
  BallotRuleError,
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

// ---- Voter: a recast's `min`, a u64 in decimal, kept only when a number holds it exactly ----
const minOf = (min: string | undefined): number | undefined =>
  min !== undefined && /^(0|[1-9]\d{0,15})$/.test(min) && Number.isSafeInteger(Number(min))
    ? Number(min)
    : undefined;
// ---- end of voter ----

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
    // ---- Voter (SDK spec §5): the kinds of the key set, policy, ballot and certificate checks ----
    case 'verification':
      return new VerificationError(error.reason, detail);
    case 'electionNotReady':
      return new ElectionNotReadyError(error.reason === 'policy' ? 'policy' : 'key_set');
    case 'ballotRule':
      return new BallotRuleError(error.reason, `the votes break the ballot rule ${error.reason}`);
    case 'ballot':
      return new BallotError('cast_at_bound', { min: minOf(error.min) });
    // ---- end of voter ----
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
