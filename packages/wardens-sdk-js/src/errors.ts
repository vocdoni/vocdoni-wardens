import type { FailureKind } from './api/types';
import {
  RETRYABLE_HUB_ERROR_CODES,
  type AdmissionErrorCode,
  type HubErrorCode,
} from './protocol/codes';
import type { ProtocolVersions } from './protocol/versions';
import type { Receipt } from './receipt/receipt';
import type { Hex, UnixSeconds } from './types';

/** The stable string code of every error the SDK throws. */
export type WardensErrorCode =
  | 'CONFIG'
  | 'NOT_INITIALIZED'
  | 'TRUST_ANCHOR'
  | 'HUB_VERSION'
  | 'WASM'
  | 'SIGNER'
  | 'HUB_API'
  | 'HUB_HTTP'
  | 'HUB_NETWORK'
  | 'HUB_RESPONSE_TOO_LARGE'
  | 'HUB_DECODE'
  | 'EXPLORER_API'
  | 'VERIFICATION'
  | 'INVALID_INPUT'
  | 'ELECTION_NOT_READY'
  | 'ELECTION_FAILED'
  | 'BALLOT'
  | 'BALLOT_SUBMISSION'
  | 'ELECTION_SUBMISSION'
  | 'WAIT_TIMEOUT'
  | 'VERIFIER_UNAVAILABLE'
  | 'VERIFICATION_LIMIT';

export interface WardensErrorOptions {
  retryable?: boolean;
  cause?: unknown;
}

/** Longest hub-supplied text kept on an error object. */
export const MAX_HUB_TEXT = 512;

/** Hub text is untrusted: it is kept on the error object only, cut at {@link MAX_HUB_TEXT}. */
export const cutHubText = (text: string): string =>
  Array.from(text).slice(0, MAX_HUB_TEXT).join('');

/** Base of every error the SDK throws. `message` is SDK-written and never carries hub text. */
export class WardensError extends Error {
  readonly code: WardensErrorCode;
  /** The same call may succeed later. */
  readonly retryable: boolean;

  constructor(code: WardensErrorCode, message: string, options: WardensErrorOptions = {}) {
    super(message);
    this.name = new.target.name;
    this.code = code;
    this.retryable = options.retryable ?? false;
    if ('cause' in options) this.cause = options.cause;
  }
}

/** The configuration is invalid. */
export class ConfigError extends WardensError {
  constructor(message: string) {
    super('CONFIG', message);
  }
}

/** A method other than `api.*` was called before `init()` resolved. */
export class NotInitializedError extends WardensError {
  constructor(what = 'this call') {
    super('NOT_INITIALIZED', `${what} needs init() first`);
  }
}

export type TrustAnchorReason = 'missing' | 'malformed' | 'empty' | 'hub_not_allowed';

/**
 * The trusted-wardens list is missing, malformed or empty, or the hub's own list was asked for
 * where it is refused. Never a reason to fall back to another list.
 */
export class TrustAnchorError extends WardensError {
  readonly reason: TrustAnchorReason;

  constructor(reason: TrustAnchorReason, message: string) {
    super('TRUST_ANCHOR', message);
    this.reason = reason;
  }
}

/** The hub speaks other protocol versions than this build. */
export class HubVersionError extends WardensError {
  readonly expected: ProtocolVersions;
  readonly got: Partial<ProtocolVersions>;

  constructor(expected: ProtocolVersions, got: Partial<ProtocolVersions>) {
    super(
      'HUB_VERSION',
      `the hub speaks protocol ${got.protocol ?? '?'} envelope ${got.envelope ?? '?'}, ` +
        `this SDK protocol ${expected.protocol} envelope ${expected.envelope}`
    );
    this.expected = expected;
    this.got = got;
  }
}

/** The WASM module could not be loaded, failed its pin, trapped or lost its worker. */
export class WasmError extends WardensError {
  readonly reason: 'load' | 'integrity' | 'trap' | 'worker';

  constructor(reason: WasmError['reason'], message: string, options?: WardensErrorOptions) {
    super('WASM', message, options);
    this.reason = reason;
  }
}

export type SignerErrorReason =
  | 'missing'
  | 'bad_public_key'
  | 'bad_signature'
  | 'bad_request'
  | 'not_extractable'
  | 'destroyed'
  | 'rejected';

export class SignerError extends WardensError {
  readonly reason: SignerErrorReason;

  constructor(reason: SignerErrorReason, message: string, options?: WardensErrorOptions) {
    super('SIGNER', message, options);
    this.reason = reason;
  }
}

/** A failure talking to the hub below the API's own error answers (either API). */
export class HubError extends WardensError {
  /** The path asked for, without the hub's base URL. */
  readonly route: string;

  constructor(
    code: WardensErrorCode,
    route: string,
    message: string,
    options?: WardensErrorOptions
  ) {
    super(code, message, options);
    this.route = route;
  }
}

/** One refused package of a `BatchRejected` answer. */
export interface BatchErrorEntry {
  position: number;
  error: AdmissionErrorCode;
  /** `CastAtBehind` only: an untrusted hint. */
  min?: UnixSeconds;
}

/** The hub's `ApiError` on a `/v1` route. */
export class HubApiError extends HubError {
  readonly status: number;
  readonly hubCode: HubErrorCode;
  /** Untrusted hub text, cut at 512 characters. Never logged. */
  readonly detail: string;
  readonly batchErrors: readonly BatchErrorEntry[];
  readonly retryAfterMs?: number;

  constructor(fields: {
    route: string;
    status: number;
    hubCode: HubErrorCode;
    detail: string;
    batchErrors?: readonly BatchErrorEntry[];
    retryAfterMs?: number;
  }) {
    super(
      'HUB_API',
      fields.route,
      `the hub refused ${fields.route}: ${fields.hubCode} (HTTP ${fields.status})`,
      { retryable: RETRYABLE_HUB_ERROR_CODES.has(fields.hubCode) }
    );
    this.status = fields.status;
    this.hubCode = fields.hubCode;
    this.detail = cutHubText(fields.detail);
    this.batchErrors = Object.freeze([...(fields.batchErrors ?? [])]);
    this.retryAfterMs = fields.retryAfterMs;
  }
}

/** An error status without the API's error body, e.g. from a proxy. */
export class HubHttpError extends HubError {
  readonly status: number;
  /** Untrusted, cut at 512 characters. Never logged. */
  readonly body: string;
  readonly retryAfterMs?: number;

  constructor(route: string, status: number, body: string, retryAfterMs?: number) {
    super('HUB_HTTP', route, `the hub answered HTTP ${status} on ${route}`, {
      retryable: status >= 502 && status <= 504,
    });
    this.status = status;
    this.body = cutHubText(body);
    this.retryAfterMs = retryAfterMs;
  }
}

/** No answer: unreachable, refused by CORS (a browser cannot tell them apart) or timed out. */
export class HubNetworkError extends HubError {
  readonly timedOut: boolean;

  constructor(route: string, timedOut: boolean, cause?: unknown) {
    super(
      'HUB_NETWORK',
      route,
      timedOut ? `the hub did not answer ${route} in time` : `the hub is unreachable (${route})`,
      { retryable: true, cause }
    );
    this.timedOut = timedOut;
  }
}

/** The answer was larger than the cap of its route. */
export class HubResponseTooLargeError extends HubError {
  readonly limit: number;

  constructor(route: string, limit: number) {
    super('HUB_RESPONSE_TOO_LARGE', route, `the answer to ${route} is over ${limit} bytes`);
    this.limit = limit;
  }
}

/** A success answer that is not what the route serves. */
export class HubDecodeError extends HubError {
  constructor(route: string, what: string) {
    super('HUB_DECODE', route, `the answer to ${route} is malformed: ${what}`);
  }
}

/** Error codes of the hub's JSON explorer API; codes are never reused. */
export const ExplorerErrorCode = {
  BadParameter: 4000,
  UnknownParameter: 4001,
  MalformedHex: 4002,
  ElectionNotFound: 4040,
  BatchNotFound: 4041,
  PageNotFound: 4043,
  RouteNotFound: 4044,
  MethodNotAllowed: 4050,
  Internal: 5000,
  Busy: 5030,
} as const;

/** The JSON explorer API (`/explorer/v1`) answered with its `{error, code}` body. */
export class ExplorerApiError extends WardensError {
  /** The API's numeric code ({@link ExplorerErrorCode}). */
  readonly apiCode: number;
  readonly status: number;
  /** Seconds from the `Retry-After` header. */
  readonly retryAfter?: number;
  /** Untrusted hub text, cut at 512 characters. Never logged. */
  readonly detail: string;

  constructor(fields: { apiCode: number; status: number; detail: string; retryAfter?: number }) {
    super('EXPLORER_API', `explorer API error ${fields.apiCode} (HTTP ${fields.status})`, {
      retryable: fields.apiCode === ExplorerErrorCode.Busy,
    });
    this.apiCode = fields.apiCode;
    this.status = fields.status;
    this.retryAfter = fields.retryAfter;
    this.detail = cutHubText(fields.detail);
  }

  /** The election, batch, page or route does not exist. */
  get notFound(): boolean {
    return this.status === 404;
  }

  /** The hub's explorer readers are full; the SDK already waited and retried. */
  get busy(): boolean {
    return this.apiCode === ExplorerErrorCode.Busy;
  }
}

/** Hub data failed a check against the organizer's signature or the trusted list. */
export class VerificationError extends WardensError {
  readonly reason: string;
  readonly detail: string;

  constructor(reason: string, detail: string, options?: WardensErrorOptions) {
    super('VERIFICATION', `verification failed: ${reason}`, options);
    this.reason = reason;
    this.detail = detail;
  }
}

/** The caller's input breaks an integer bound, the params, the ballot rules or a credential. */
export class InvalidInputError extends WardensError {
  readonly reason: string;

  constructor(reason: string, message: string) {
    super('INVALID_INPUT', message);
    this.reason = reason;
  }
}

export class BallotRuleError extends InvalidInputError {}

/** A receipt that is not `{electionId, pkgDigest, paramsHex}`. */
export class ReceiptError extends InvalidInputError {
  constructor(message: string) {
    super('receipt', message);
  }
}

export class ElectionNotReadyError extends WardensError {
  readonly what: 'key_set' | 'policy';

  constructor(what: ElectionNotReadyError['what']) {
    super('ELECTION_NOT_READY', `the election has no ${what.replace('_', ' ')} yet`);
    this.what = what;
  }
}

export class ElectionFailedError extends WardensError {
  readonly state = 'failed' as const;
  readonly failure: FailureKind;

  constructor(failure: FailureKind) {
    super('ELECTION_FAILED', `the election failed: ${failure}`);
    this.failure = failure;
  }
}

export type BallotErrorReason = AdmissionErrorCode | 'cast_at_bound' | 'rejected';

/** The hub refused a ballot, or it cannot be recast within the bounds. */
export class BallotError extends WardensError {
  readonly reason: BallotErrorReason;
  readonly min?: UnixSeconds;
  readonly rejectedBy?: number;

  constructor(reason: BallotErrorReason, fields: { min?: UnixSeconds; rejectedBy?: number } = {}) {
    // QuarantineFull: neither logged nor held, so the same envelope may be admitted later.
    super('BALLOT', `the ballot was refused: ${reason}`, {
      retryable: reason === 'QuarantineFull',
    });
    this.reason = reason;
    this.min = fields.min;
    this.rejectedBy = fields.rejectedBy;
  }
}

const retryableCause = (cause: unknown) => cause instanceof WardensError && cause.retryable;

/** A signed ballot exists; `cause` is what went wrong (a HubError, a BallotError, an abort reason). */
export class BallotSubmissionError extends WardensError {
  readonly receipt: Receipt;
  readonly castAt: UnixSeconds;
  readonly recast: boolean;
  readonly outcome: 'not_submitted' | 'unknown';

  constructor(fields: {
    receipt: Receipt;
    castAt: UnixSeconds;
    recast: boolean;
    outcome: 'not_submitted' | 'unknown';
    cause: unknown;
  }) {
    super('BALLOT_SUBMISSION', `the ballot's submission outcome is ${fields.outcome}`, {
      retryable: retryableCause(fields.cause),
      cause: fields.cause,
    });
    this.receipt = fields.receipt;
    this.castAt = fields.castAt;
    this.recast = fields.recast;
    this.outcome = fields.outcome;
  }
}

/** A signed election exists; `cause` is what went wrong. */
export class ElectionSubmissionError extends WardensError {
  readonly electionId: Hex;
  readonly paramsHex: Hex;
  readonly outcome: 'not_submitted' | 'unknown';

  constructor(fields: {
    electionId: Hex;
    paramsHex: Hex;
    outcome: 'not_submitted' | 'unknown';
    cause: unknown;
  }) {
    super('ELECTION_SUBMISSION', `the election's submission outcome is ${fields.outcome}`, {
      retryable: retryableCause(fields.cause),
      cause: fields.cause,
    });
    this.electionId = fields.electionId;
    this.paramsHex = fields.paramsHex;
    this.outcome = fields.outcome;
  }
}

export class WaitTimeoutError extends WardensError {
  readonly what: string;
  readonly waitedMs: number;

  constructor(what: string, waitedMs: number) {
    super('WAIT_TIMEOUT', `gave up waiting for ${what} after ${waitedMs} ms`);
    this.what = what;
    this.waitedMs = waitedMs;
  }
}

/**
 * No verifier was configured, or it could not be loaded.
 * @deprecated Checks run on the WASM runtime, whose failures are {@link WasmError}.
 */
export class VerifierUnavailableError extends WardensError {
  constructor(message: string) {
    super('VERIFIER_UNAVAILABLE', message);
  }
}

/** Whether `err` is the hub's `ApiError` with `code`. */
export const hasHubErrorCode = (err: unknown, code: HubErrorCode): err is HubApiError =>
  err instanceof HubApiError && err.hubCode === code;

/** @deprecated Renamed {@link TrustAnchorError}. */
export const TrustListError = TrustAnchorError;
/** @deprecated Renamed {@link TrustAnchorError}. */
export type TrustListError = TrustAnchorError;
