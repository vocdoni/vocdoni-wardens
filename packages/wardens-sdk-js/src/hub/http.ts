import { HubNetworkError, HubResponseTooLargeError, WardensError } from '../errors';

/** Waits `ms`, or rejects with the signal's reason; no timer survives an abort. */
export type Sleep = (ms: number, signal?: AbortSignal) => Promise<void>;

export const sleep: Sleep = (ms, signal) =>
  new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason);
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    signal?.addEventListener('abort', onAbort, { once: true });
  });

/** `Retry-After` in ms, from whole seconds only; HTTP dates are ignored, as the Rust client does. */
export const retryAfterMs = (headers: Headers): number | undefined => {
  const value = headers.get('retry-after')?.trim();
  if (value === undefined || !/^\d{1,9}$/.test(value)) return undefined;
  return Number(value) * 1000;
};

/** Reads a body of at most `limit` bytes, declared or streamed; the rest is never buffered. */
export const readBody = async (
  response: Response,
  limit: number,
  route: string,
  signal?: AbortSignal
): Promise<Uint8Array> => {
  const declared = response.headers.get('content-length');
  if (declared !== null && /^\d+$/.test(declared) && Number(declared) > limit) {
    await response.body?.cancel().catch(() => undefined);
    throw new HubResponseTooLargeError(route, limit);
  }
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer());
    if (bytes.length > limit) throw new HubResponseTooLargeError(route, limit);
    return bytes;
  }
  const reader = response.body.getReader();
  // A body that ignores the request's signal would otherwise outlive its timeout.
  const onAbort = () => void reader.cancel().catch(() => undefined);
  signal?.addEventListener('abort', onAbort, { once: true });
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (signal?.aborted) throw new Error('aborted');
      if (done) break;
      size += value.length;
      if (size > limit) {
        await reader.cancel().catch(() => undefined);
        throw new HubResponseTooLargeError(route, limit);
      }
      chunks.push(value);
    }
  } finally {
    signal?.removeEventListener('abort', onAbort);
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
};

export interface Exchange {
  status: number;
  headers: Headers;
  body: Uint8Array;
}

/**
 * One request, body included, under `timeoutMs`. An abort of `signal` rejects with its reason;
 * a timeout or a transport failure is a {@link HubNetworkError}.
 */
export const exchange = async (
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  {
    route,
    timeoutMs,
    maxBytes,
    signal,
  }: { route: string; timeoutMs: number; maxBytes: number; signal?: AbortSignal }
): Promise<Exchange> => {
  if (signal?.aborted) throw signal.reason;
  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const onAbort = () => controller.abort();
  signal?.addEventListener('abort', onAbort, { once: true });
  try {
    // The hub never redirects; following one would send the request to another host.
    const response = await fetchImpl(url, {
      ...init,
      signal: controller.signal,
      redirect: 'error',
    });
    const body = await readBody(response, maxBytes, route, controller.signal);
    return { status: response.status, headers: response.headers, body };
  } catch (err) {
    if (signal?.aborted) throw signal.reason;
    if (err instanceof WardensError) throw err;
    throw new HubNetworkError(route, timedOut, err);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', onAbort);
  }
};

/** The GET retry of the Rust `HubClient`: tries, total wait and the wait without a hint. */
export const GET_TRIES = 8;
export const GET_RETRY_BUDGET_MS = 60_000;
export const DEFAULT_RETRY_AFTER_MS = 1_000;

/**
 * Runs `once` until it succeeds or fails otherwise than `busy(err)`, waiting the error's
 * `Retry-After` (1 s without one) between tries: at most {@link GET_TRIES} tries and
 * {@link GET_RETRY_BUDGET_MS} of waits (`HubClient::get_limited`).
 */
export const getWithRetry = async <T>(
  once: () => Promise<T>,
  busy: (err: unknown) => number | undefined | false,
  wait: Sleep,
  signal: AbortSignal | undefined,
  onRetry?: (err: unknown, waitMs: number, tries: number) => void
): Promise<T> => {
  let waited = 0;
  for (let tries = 1; ; tries++) {
    try {
      return await once();
    } catch (err) {
      const hint = busy(err);
      if (hint === false) throw err;
      const ms = hint ?? DEFAULT_RETRY_AFTER_MS;
      if (tries >= GET_TRIES || waited + ms > GET_RETRY_BUDGET_MS) throw err;
      onRetry?.(err, ms, tries);
      await wait(ms, signal);
      waited += ms;
    }
  }
};
