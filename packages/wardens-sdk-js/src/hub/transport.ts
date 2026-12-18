import {
  DEFAULT_RETRY,
  DEFAULT_TIMEOUTS,
  resolveFetch,
  silentLogger,
  type CallOptions,
  type Logger,
  type RetryPolicy,
} from '../config';
import {
  ConfigError,
  HubApiError,
  HubDecodeError,
  HubHttpError,
  MAX_HUB_TEXT,
  type BatchErrorEntry,
} from '../errors';
import { requireSafeUint } from '../integers';
import {
  isAdmissionErrorCode,
  isHubErrorCode,
  type AdmissionErrorCode,
  type HubErrorCode,
} from '../protocol/codes';
import { PROTOCOL_VERSIONS } from '../protocol/versions';
import { normalizeHubUrl } from '../utils/url';
import { exchange, getWithRetry, retryAfterMs, sleep as realSleep, type Sleep } from './http';
import { randomJitter, withRetry, type Jitter } from './retry';

/** `wire::MAX_BODY_BYTES`: the cap of every `/v1` answer unless the route sets its own. */
export const MAX_BODY_BYTES = 64 * 1024 * 1024;
/** `wardens_hub::api::MAX_POLICY_BYTES`. */
export const MAX_POLICY_BYTES = 8192;

const OCTETS = 'application/octet-stream';
/** `wire::PROTOCOL_HEADER`: every POST names the protocol it speaks. */
const PROTOCOL_HEADER = 'wardens-protocol';

/** A decoded `wire::ApiError`, as the WASM `decode_api_error` returns it (u64 as decimal). */
export interface DecodedApiError {
  code: HubErrorCode;
  detail: string;
  batchErrors: { position: number; error: AdmissionErrorCode; min?: string | number }[];
}

/** Decodes a postcard `ApiError`; `null` when the bytes are not one. Supplied by the runtime. */
export type ApiErrorDecoder = (
  body: Uint8Array
) => DecodedApiError | null | Promise<DecodedApiError | null>;

export interface HubTransportOptions {
  hubUrl: string;
  fetch?: typeof fetch;
  timeouts?: { requestMs?: number; submitMs?: number };
  retry?: RetryPolicy;
  logger?: Logger;
  /** Without one, every error answer is a {@link HubHttpError}. */
  decodeApiError?: ApiErrorDecoder;
  /** Test seams: the wait between tries and the jitter draw. */
  sleep?: Sleep;
  jitter?: Jitter;
}

export interface GetOptions extends CallOptions {
  maxBytes?: number;
}

export interface PostOptions extends CallOptions {
  maxBytes?: number;
  timeoutMs?: number;
  /** `true` retries under the transport's policy; default false (one try). */
  retry?: boolean | RetryPolicy;
  /** Default `application/octet-stream` (postcard). */
  contentType?: string;
  onRetry?: (err: unknown, waitMs: number, attempt: number) => void;
}

/**
 * The postcard client of the hub's `/v1` routes: bytes in, bytes out, with body caps, per
 * request timeouts, the Rust retry schedules and the error mapping of the Rust `HubClient`.
 */
export class HubTransport {
  readonly hubUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeouts: { requestMs: number; submitMs: number };
  private readonly retry: { attempts: number; backoffMs: number };
  private readonly logger: Logger;
  private readonly decodeApiError?: ApiErrorDecoder;
  private readonly wait: Sleep;
  private readonly jitter: Jitter;

  constructor(options: HubTransportOptions) {
    try {
      this.hubUrl = normalizeHubUrl(options.hubUrl);
    } catch (err) {
      throw new ConfigError(err instanceof Error ? err.message : 'hubUrl is invalid');
    }
    this.fetchImpl = resolveFetch(options.fetch);
    this.timeouts = { ...DEFAULT_TIMEOUTS, ...options.timeouts };
    this.retry = { ...DEFAULT_RETRY, ...options.retry };
    this.logger = options.logger ?? silentLogger;
    this.decodeApiError = options.decodeApiError;
    this.wait = options.sleep ?? realSleep;
    this.jitter = options.jitter ?? randomJitter;
  }

  /** A GET; `Busy` and `Unavailable` are tried again (8 tries, 60 s of `Retry-After` waits). */
  get(route: string, options: GetOptions = {}): Promise<Uint8Array> {
    const once = () =>
      this.once(
        route,
        { method: 'GET', headers: { Accept: OCTETS } },
        {
          timeoutMs: this.timeouts.requestMs,
          maxBytes: options.maxBytes ?? MAX_BODY_BYTES,
          signal: options.signal,
        }
      );
    const busy = (err: unknown) =>
      err instanceof HubApiError && (err.hubCode === 'Busy' || err.hubCode === 'Unavailable')
        ? err.retryAfterMs
        : false;
    return getWithRetry(once, busy, this.wait, options.signal, (err, waitMs, tries) =>
      this.logRetry(route, err, waitMs, tries)
    );
  }

  /** A POST of `body`; retried on retryable errors only when `retry` asks for it. */
  post(route: string, body: Uint8Array, options: PostOptions = {}): Promise<Uint8Array> {
    const once = () =>
      this.once(
        route,
        {
          method: 'POST',
          headers: {
            Accept: OCTETS,
            'Content-Type': options.contentType ?? OCTETS,
            [PROTOCOL_HEADER]: String(PROTOCOL_VERSIONS.protocol),
          },
          body: body as BodyInit,
        },
        {
          timeoutMs: options.timeoutMs ?? this.timeouts.requestMs,
          maxBytes: options.maxBytes ?? MAX_BODY_BYTES,
          signal: options.signal,
        }
      );
    if (!options.retry) return once();
    const policy = options.retry === true ? this.retry : { ...this.retry, ...options.retry };
    return withRetry(once, {
      ...policy,
      signal: options.signal,
      sleep: this.wait,
      jitter: this.jitter,
      onRetry: (err, waitMs, attempt) => {
        this.logRetry(route, err, waitMs, attempt - 1);
        options.onRetry?.(err, waitMs, attempt);
      },
    });
  }

  private async once(
    route: string,
    init: RequestInit,
    limits: { timeoutMs: number; maxBytes: number; signal?: AbortSignal }
  ): Promise<Uint8Array> {
    if (!route.startsWith('/v1/')) throw new ConfigError(`not a /v1 route: ${route}`);
    const started = Date.now();
    const res = await exchange(this.fetchImpl, this.hubUrl + route, init, { route, ...limits });
    this.logger.debug('hub answer', {
      route,
      status: res.status,
      bytes: res.body.length,
      durationMs: Date.now() - started,
    });
    if (res.status >= 200 && res.status < 300) return res.body;
    throw await this.errorOf(route, res.status, res.body, retryAfterMs(res.headers));
  }

  private async errorOf(
    route: string,
    status: number,
    body: Uint8Array,
    hint: number | undefined
  ): Promise<Error> {
    let decoded: DecodedApiError | null = null;
    try {
      decoded = this.decodeApiError ? await this.decodeApiError(body) : null;
    } catch {
      decoded = null;
    }
    if (decoded === null) {
      // Four bytes per character at most: enough for the 512 characters kept.
      const text = new TextDecoder().decode(body.subarray(0, 4 * MAX_HUB_TEXT));
      return new HubHttpError(route, status, text, hint);
    }
    const { code, detail, batchErrors } = decoded;
    if (!isHubErrorCode(code) || typeof detail !== 'string' || !Array.isArray(batchErrors)) {
      return new HubDecodeError(route, 'an ApiError of an unknown shape');
    }
    const entries: BatchErrorEntry[] = [];
    for (const entry of batchErrors) {
      const parsed = batchErrorOf(entry);
      if (!parsed) return new HubDecodeError(route, 'a batch error of an unknown shape');
      entries.push(parsed);
    }
    return new HubApiError({
      route,
      status,
      hubCode: code,
      detail,
      batchErrors: entries,
      retryAfterMs: hint,
    });
  }

  private logRetry(route: string, err: unknown, waitMs: number, attempt: number) {
    const hubCode = err instanceof HubApiError ? err.hubCode : '';
    this.logger.warn('hub retry', { route, attempt, waitMs: Math.round(waitMs), hubCode });
  }
}

const batchErrorOf = (entry: unknown): BatchErrorEntry | null => {
  const { position, error, min } = (entry ?? {}) as Record<string, unknown>;
  if (!isAdmissionErrorCode(error)) return null;
  try {
    const out: BatchErrorEntry = { position: requireSafeUint(position, 'position'), error };
    if (min !== undefined) {
      const value = typeof min === 'string' && /^(0|[1-9]\d{0,15})$/.test(min) ? Number(min) : min;
      out.min = requireSafeUint(value, 'min');
    }
    return out;
  } catch {
    return null;
  }
};
