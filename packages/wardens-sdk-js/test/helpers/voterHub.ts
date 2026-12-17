import type { Sleep } from '../../src/hub/http';

/** One request the fake hub saw. */
export interface Seen {
  method: string;
  path: string;
  body?: Uint8Array;
}

/** An answer: bytes or JSON, a status, headers; `drop` fails the request as the network would. */
export interface Answer {
  status?: number;
  bytes?: Uint8Array;
  json?: unknown;
  headers?: Record<string, string>;
  drop?: boolean;
  /** Never answers; only an abort of the request ends it. */
  hang?: boolean;
}

/**
 * A `fetch` over `handler`, which records every request and how many are still pending: an
 * aborted request settles at once, as a browser's does.
 */
export const voterHub = (handler: (req: Seen) => Answer | Promise<Answer>) => {
  const seen: Seen[] = [];
  let pending = 0;
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const req: Seen = { method: init?.method ?? 'GET', path: url.pathname };
    if (init?.body instanceof Uint8Array) req.body = new Uint8Array(init.body);
    seen.push(req);
    const signal = init?.signal ?? undefined;
    pending++;
    try {
      signal?.throwIfAborted();
      const answer = await Promise.race([
        Promise.resolve(handler(req)),
        new Promise<never>((_, reject) => {
          signal?.addEventListener('abort', () => reject(signal.reason), { once: true });
        }),
      ]);
      signal?.throwIfAborted();
      if (answer.hang) {
        await new Promise<never>((_, reject) => {
          signal?.addEventListener('abort', () => reject(signal.reason), { once: true });
        });
      }
      if (answer.drop) throw new TypeError('fetch failed');
      const body = answer.bytes ?? new TextEncoder().encode(JSON.stringify(answer.json ?? {}));
      return new Response(body as BodyInit, {
        status: answer.status ?? 200,
        headers: {
          'content-type': answer.bytes ? 'application/octet-stream' : 'application/json',
          ...answer.headers,
        },
      });
    } finally {
      pending--;
    }
  }) as typeof fetch;
  return {
    fetchImpl,
    seen,
    pending: () => pending,
    count: (method: string, path: string) =>
      seen.filter(r => r.method === method && r.path === path).length,
  };
};

/** A wait that resolves at once, records its length and counts the waits still pending. */
export const recordingSleep = (advance?: (ms: number) => void) => {
  const waits: number[] = [];
  let pending = 0;
  const sleep: Sleep = (ms, signal) => {
    waits.push(ms);
    if (signal?.aborted) return Promise.reject(signal.reason);
    advance?.(ms);
    pending++;
    return new Promise<void>((resolve, reject) => {
      const onAbort = () => {
        pending--;
        reject(signal?.reason);
      };
      signal?.addEventListener('abort', onAbort, { once: true });
      setImmediate(() => {
        if (signal?.aborted) return;
        signal?.removeEventListener('abort', onAbort);
        pending--;
        resolve();
      });
    });
  };
  return { sleep, waits, pending: () => pending };
};

/** A wait that never ends unless aborted: for an abort during a retry or a poll wait. */
export const stuckSleep = () => {
  let pending = 0;
  const sleep: Sleep = (_ms, signal) =>
    new Promise<void>((_, reject) => {
      pending++;
      signal?.addEventListener(
        'abort',
        () => {
          pending--;
          reject(signal.reason);
        },
        { once: true }
      );
    });
  return { sleep, pending: () => pending };
};
