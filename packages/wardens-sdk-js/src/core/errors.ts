/** Base of every error this SDK throws. */
export class WardensError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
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

/** The hub answered with an error status and its `{error, code}` body. */
export class WardensApiError extends WardensError {
  /** The API's numeric code, or 0 when the body carried none. */
  readonly code: number;
  /** The HTTP status. */
  readonly status: number;
  /** Seconds from the `Retry-After` header of a busy answer. */
  readonly retryAfter?: number;

  constructor(message: string, code: number, status: number, retryAfter?: number) {
    super(message);
    this.code = code;
    this.status = status;
    this.retryAfter = retryAfter;
  }

  /** The election, batch, page or route does not exist. */
  get notFound(): boolean {
    return this.status === 404;
  }

  /** The hub's explorer readers are full; try again after `retryAfter`. */
  get busy(): boolean {
    return this.code === ExplorerErrorCode.Busy || this.status === 503;
  }
}

export type NetworkErrorKind = 'unreachable' | 'notAHub' | 'timeout' | 'aborted';

/**
 * No usable answer. A browser cannot tell a host that is down from one that sends no CORS
 * headers, so both are `unreachable`; `notAHub` is an answer that is not the explorer API's.
 */
export class WardensNetworkError extends WardensError {
  readonly kind: NetworkErrorKind;
  readonly url: string;

  constructor(kind: NetworkErrorKind, url: string, detail?: string) {
    super(WardensNetworkError.describe(kind) + (detail ? `: ${detail}` : ''));
    this.kind = kind;
    this.url = url;
  }

  private static describe(kind: NetworkErrorKind): string {
    switch (kind) {
      case 'timeout':
        return 'the hub did not answer in time';
      case 'aborted':
        return 'the request was cancelled';
      case 'notAHub':
        return 'the answer is not from a hub that serves the explorer';
      default:
        return 'unreachable, or not a hub that serves the explorer (CORS)';
    }
  }
}

/** A value given to the SDK is not what the hub would accept (an id that is not hex, a bad page). */
export class WardensInputError extends WardensError {}

/** A 200 answer that breaks the API's conventions, such as a u64 sent as a JSON number. */
export class WardensResponseError extends WardensError {}

/** The trusted-wardens list is missing or malformed. Never a reason to fall back to another list. */
export class TrustListError extends WardensError {}

/** A receipt file that is not `{electionId, pkgDigest, paramsHex}`. */
export class ReceiptError extends WardensError {}

/** No verifier was configured, or it could not be loaded. */
export class VerifierUnavailableError extends WardensError {}
