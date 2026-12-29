import { WardensError } from '../errors';
import { sleep as realSleep, type Sleep } from './http';

/** Longest wait before one retry, jitter excluded; also bounds a hub's `Retry-After`. */
export const MAX_DELAY_MS = 10_000;
/** Longest total wait across the retries of one call; request durations do not count. */
export const MAX_TOTAL_WAIT_MS = 60_000;

/** A uniform draw in [0, 1000]: the `jitter % 1001` of the Rust schedule. */
export type Jitter = () => number;
export const randomJitter: Jitter = () => Math.floor(Math.random() * 1001);

/**
 * Wait before retry `retry` (1-based) after `waitedMs` in all, or `null` once the budget is
 * spent: `backoffMs * 2^(retry-1)` or a longer `Retry-After`, capped at {@link MAX_DELAY_MS},
 * plus `jitter / 2000` of it (`RetryPolicy::next_wait`).
 */
export const nextWait = (
  backoffMs: number,
  retry: number,
  retryAfterMs: number | undefined,
  waitedMs: number,
  jitter: number
): number | null => {
  const left = MAX_TOTAL_WAIT_MS - waitedMs;
  if (left <= 0) return null;
  const exp = backoffMs * 2 ** Math.min(Math.max(retry - 1, 0), 31);
  const base = Math.min(Math.max(exp, retryAfterMs ?? 0), MAX_DELAY_MS);
  const extra = base * ((jitter % 1001) / 2000);
  return Math.min(base + extra, left);
};

export interface RetryOptions {
  attempts: number;
  backoffMs: number;
  signal?: AbortSignal;
  /** Default: the error is a `WardensError` with `retryable`. */
  retryable?: (err: unknown) => boolean;
  onRetry?: (err: unknown, waitMs: number, attempt: number) => void;
  sleep?: Sleep;
  jitter?: Jitter;
}

const hintOf = (err: unknown): number | undefined => {
  const ms = (err as { retryAfterMs?: unknown } | null)?.retryAfterMs;
  return typeof ms === 'number' ? ms : undefined;
};

/**
 * Runs `attempt` (1-based) until it succeeds, fails with an error that is not retryable, the
 * tries run out or the wait budget is spent; then the last error is thrown.
 */
export const withRetry = async <T>(
  attempt: (n: number) => Promise<T>,
  options: RetryOptions
): Promise<T> => {
  const retryable =
    options.retryable ?? ((err: unknown) => err instanceof WardensError && err.retryable);
  const wait = options.sleep ?? realSleep;
  const jitter = options.jitter ?? randomJitter;
  let waited = 0;
  let last: { err: unknown } | undefined;
  for (let n = 1; n <= Math.max(1, options.attempts); n++) {
    if (last) {
      const ms = nextWait(options.backoffMs, n - 1, hintOf(last.err), waited, jitter());
      if (ms === null) break;
      options.onRetry?.(last.err, ms, n);
      await wait(ms, options.signal);
      waited += ms;
    }
    if (options.signal?.aborted) throw options.signal.reason;
    try {
      return await attempt(n);
    } catch (err) {
      if (options.signal?.aborted || !retryable(err)) throw err;
      last = { err };
    }
  }
  throw (last as { err: unknown }).err;
};
