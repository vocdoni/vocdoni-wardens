import { ConfigError, InvalidInputError } from './errors';
import { requireSafeUint } from './integers';
import type { WardensSigner } from './keys/types';
import { isRuntime } from './runtime/create';
import { checkRuntimeOptions } from './runtime/runtime';
import type { RuntimeOptions, WardensRuntime } from './runtime/types';
import type { UnixSeconds } from './types';
import { normalizeHubUrl } from './utils/url';
import type { Verifier } from './verifier/types';

/** Retries of retryable failures: Rust's `RetryPolicy`. */
export interface RetryPolicy {
  /** Tries in all, the first included. Default 16. */
  attempts?: number;
  /** The first wait; each retry doubles it. Default 250. */
  backoffMs?: number;
}

export type LogFields = Readonly<Record<string, string | number | boolean>>;

/** Silent by default. Fields never carry seeds, votes, credentials, package bytes or hub text. */
export interface Logger {
  debug(message: string, fields?: LogFields): void;
  info(message: string, fields?: LogFields): void;
  warn(message: string, fields?: LogFields): void;
  error(message: string, fields?: LogFields): void;
}

export interface CallOptions {
  signal?: AbortSignal;
}

export interface WaitOptions extends CallOptions {
  timeoutMs?: number;
  pollIntervalMs?: number;
}

/** Configuration of a `WardensSDK`. Only `hubUrl` is required. */
export interface WardensSDKConfig {
  /** Base URL of the hub. Required; the SDK embeds none. */
  hubUrl: string;
  /**
   * The trusted wardens list, `<SLH-DSA public key hex> <name>` per line: the trust anchor of
   * every check. Take it from the organizer or the wardens, never from the hub being checked.
   */
  trustedWardens?: string;
  /** Where the list came from (shown in reports). Default 'user'. */
  trustSource?: 'user' | 'config';
  /** The key of the calls that sign. The SDK never destroys it; its owner does. */
  signer?: WardensSigner;
  /** For the SDK's own requests. */
  fetch?: typeof fetch;
  /** Every `now`, `cast_at` and close time comes from it. Default: the system clock. */
  clock?: () => UnixSeconds;
  timeouts?: {
    /** Each GET and the create, close and extend POSTs. Default 60_000. */
    requestMs?: number;
    /** `POST /batches`, above the hub's ack timeout. Default 120_000. */
    submitMs?: number;
  };
  retry?: RetryPolicy;
  /**
   * A shared runtime, which this SDK never destroys, or options for one it owns. Default: the
   * shared default runtime.
   */
  runtime?: WardensRuntime | RuntimeOptions;
  /** Check at init that the hub speaks this build's protocol versions. Default true. */
  verifyHub?: boolean;
  logger?: Logger;
  /** @deprecated U0's verifier; without it, checks run on the runtime. */
  verifier?: Verifier;
}

/** Where an SDK's runtime comes from. */
export type RuntimeChoice =
  | { kind: 'default' }
  | { kind: 'shared'; runtime: WardensRuntime }
  | { kind: 'owned'; options: RuntimeOptions };

/** The configuration with its defaults applied, without functions or the list text. */
export interface WardensSDKSettings {
  hubUrl: string;
  trustedWardens: boolean;
  trustSource: 'user' | 'config' | null;
  timeouts: { requestMs: number; submitMs: number };
  retry: { attempts: number; backoffMs: number };
  verifyHub: boolean;
}

/** The configuration as the SDK uses it. */
export interface ResolvedConfig {
  settings: WardensSDKSettings;
  trustedWardens?: string;
  signer?: WardensSigner;
  fetch: typeof fetch;
  clock: () => UnixSeconds;
  logger: Logger;
  runtime: RuntimeChoice;
  verifier?: Verifier;
}

export const DEFAULT_TIMEOUTS = Object.freeze({ requestMs: 60_000, submitMs: 120_000 });
export const DEFAULT_RETRY = Object.freeze({ attempts: 16, backoffMs: 250 });

const noop = () => undefined;
export const silentLogger: Logger = Object.freeze({
  debug: noop,
  info: noop,
  warn: noop,
  error: noop,
});

export const systemClock = (): UnixSeconds => Math.floor(Date.now() / 1000);

/** The global `fetch`, looked up per call so that one replaced later (tests, mocks) is used. */
export const resolveFetch = (custom?: typeof fetch): typeof fetch => {
  if (custom !== undefined) {
    if (typeof custom !== 'function') throw new ConfigError('fetch must be a function');
    // A browser's own fetch throws "Illegal invocation" unless called on the global object.
    return (input, init) => custom.call(globalThis, input, init);
  }
  if (typeof globalThis.fetch !== 'function') {
    throw new ConfigError('no global fetch; pass `fetch` in the configuration');
  }
  return (input, init) => globalThis.fetch(input, init);
};

const positive = (value: unknown, what: string, fallback: number, min = 1): number => {
  if (value === undefined) return fallback;
  try {
    return requireSafeUint(value, what, { min });
  } catch {
    throw new ConfigError(`${what} must be an integer of at least ${min}`);
  }
};

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null;

/** Validates a configuration and applies its defaults; throws {@link ConfigError}. */
export const resolveConfig = (config: WardensSDKConfig): ResolvedConfig => {
  if (!isObject(config)) throw new ConfigError('the configuration must be an object');
  let hubUrl: string;
  try {
    hubUrl = normalizeHubUrl(config.hubUrl);
  } catch (err) {
    throw new ConfigError(err instanceof Error ? err.message : 'hubUrl is invalid');
  }

  const { trustedWardens, trustSource } = config;
  if (trustedWardens !== undefined && typeof trustedWardens !== 'string') {
    throw new ConfigError('trustedWardens must be the text of the list');
  }
  if ((trustSource as string) === 'hub') {
    throw new ConfigError(
      'trustSource "hub" is gone: use verifyElection(id, { selfConsistency: true })'
    );
  }
  if (trustSource !== undefined && trustSource !== 'user' && trustSource !== 'config') {
    throw new ConfigError('trustSource must be "user" or "config"');
  }
  if (trustSource !== undefined && trustedWardens === undefined) {
    throw new ConfigError('trustSource needs trustedWardens');
  }
  const { signer } = config;
  if (
    signer !== undefined &&
    (!isObject(signer) ||
      signer.algorithm !== 'ML-DSA-65' ||
      typeof signer.getPublicKey !== 'function' ||
      typeof signer.sign !== 'function')
  ) {
    throw new ConfigError('signer must be an ML-DSA-65 WardensSigner');
  }
  if (config.clock !== undefined && typeof config.clock !== 'function') {
    throw new ConfigError('clock must be a function');
  }
  if (config.verifyHub !== undefined && typeof config.verifyHub !== 'boolean') {
    throw new ConfigError('verifyHub must be a boolean');
  }
  const logger = config.logger ?? silentLogger;
  if (
    !isObject(logger) ||
    !['debug', 'info', 'warn', 'error'].every(k => typeof logger[k as keyof Logger] === 'function')
  ) {
    throw new ConfigError('logger must have debug, info, warn and error functions');
  }
  if (config.timeouts !== undefined && !isObject(config.timeouts)) {
    throw new ConfigError('timeouts must be an object');
  }
  if (config.retry !== undefined && !isObject(config.retry)) {
    throw new ConfigError('retry must be an object');
  }
  if (
    isObject(config.runtime) &&
    !isRuntime(config.runtime) &&
    typeof config.runtime.destroy === 'function'
  ) {
    throw new ConfigError('runtime must come from createRuntime(), or be its options');
  }
  const runtime: RuntimeChoice =
    config.runtime === undefined
      ? { kind: 'default' }
      : isRuntime(config.runtime)
        ? { kind: 'shared', runtime: config.runtime }
        : { kind: 'owned', options: checkRuntimeOptions(config.runtime) };

  return {
    settings: {
      hubUrl,
      trustedWardens: trustedWardens !== undefined,
      trustSource: trustedWardens === undefined ? null : (trustSource ?? 'user'),
      timeouts: {
        requestMs: positive(
          config.timeouts?.requestMs,
          'timeouts.requestMs',
          DEFAULT_TIMEOUTS.requestMs
        ),
        submitMs: positive(
          config.timeouts?.submitMs,
          'timeouts.submitMs',
          DEFAULT_TIMEOUTS.submitMs
        ),
      },
      retry: {
        attempts: positive(config.retry?.attempts, 'retry.attempts', DEFAULT_RETRY.attempts),
        backoffMs: positive(config.retry?.backoffMs, 'retry.backoffMs', DEFAULT_RETRY.backoffMs, 0),
      },
      verifyHub: config.verifyHub ?? true,
    },
    trustedWardens,
    signer,
    fetch: resolveFetch(config.fetch),
    clock: config.clock ?? systemClock,
    logger,
    runtime,
    verifier: config.verifier,
  };
};

/** The clock's reading, through the integer boundary: a broken clock never reaches a signature. */
export const readClock = (clock: () => UnixSeconds): UnixSeconds => {
  let now: unknown;
  try {
    now = clock();
  } catch {
    throw new InvalidInputError('clock', 'the clock threw');
  }
  return requireSafeUint(now, 'the clock');
};
