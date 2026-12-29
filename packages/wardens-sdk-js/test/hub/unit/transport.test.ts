import {
  HUB_ERROR_CODES,
  HubApiError,
  HubDecodeError,
  HubHttpError,
  HubNetworkError,
  HubResponseTooLargeError,
  MAX_BODY_BYTES,
  MAX_DELAY_MS,
  MAX_TOTAL_WAIT_MS,
  hasHubErrorCode,
  nextWait,
  type DecodedApiError,
  type HubErrorCode,
} from '../../../src';
import { HubTransport } from '../../../src/hub/transport';
import { withRetry } from '../../../src/hub/retry';
import { recordingLogger } from '../../helpers/fakeHub';

const HUB = 'http://hub.test:8700';
const ROUTE = `/v1/elections/${'a'.repeat(64)}`;

/** Test encoding of an `ApiError`: JSON instead of postcard, decoded by `decodeApiError`. */
const apiError = (code: HubErrorCode, extra: Partial<DecodedApiError> = {}) =>
  JSON.stringify({ code, detail: '', batchErrors: [], ...extra });
const decodeApiError = (body: Uint8Array) => {
  try {
    return JSON.parse(new TextDecoder().decode(body)) as DecodedApiError;
  } catch {
    return null;
  }
};

interface Answer {
  status?: number;
  body?: string | Uint8Array;
  headers?: Record<string, string>;
}

const hub = (answer: (n: number, init?: RequestInit) => Answer | Promise<Answer>) => {
  const calls: { url: string; init?: RequestInit }[] = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({ url: String(input), init });
    const a = await answer(calls.length, init);
    return new Response((a.body ?? new Uint8Array([1, 2, 3])) as BodyInit, {
      status: a.status ?? 200,
      headers: a.headers,
    });
  }) as typeof fetch;
  return { fetchImpl, calls };
};

const transportWith = (fetchImpl: typeof fetch, extra = {}) => {
  const sleeps: number[] = [];
  const transport = new HubTransport({
    hubUrl: HUB,
    fetch: fetchImpl,
    decodeApiError,
    sleep: ms => {
      sleeps.push(ms);
      return Promise.resolve();
    },
    jitter: () => 0,
    ...extra,
  });
  return { transport, sleeps };
};

const busy = (code: HubErrorCode = 'Busy', retryAfter?: string): Answer => ({
  status: 503,
  body: apiError(code),
  headers: retryAfter === undefined ? {} : { 'Retry-After': retryAfter },
});

describe('the Rust retry schedule', () => {
  // The vectors of `sequencer.rs` `waits_grow_exponentially_with_bounded_jitter`.
  it('grows exponentially with bounded jitter, capped at 10 s', () => {
    for (const [retry, base] of [
      [1, 100],
      [2, 200],
      [3, 400],
      [4, 800],
    ]) {
      expect(nextWait(100, retry, undefined, 0, 0)).toBe(base);
      expect(nextWait(100, retry, undefined, 0, 1000)).toBe((base * 3) / 2);
      for (const seed of [1, 7, 499, 12345, Number.MAX_SAFE_INTEGER]) {
        const d = nextWait(100, retry, undefined, 0, seed) as number;
        expect(d).toBeGreaterThanOrEqual(base);
        expect(d).toBeLessThanOrEqual((base * 3) / 2);
      }
    }
    expect(nextWait(100, 60, undefined, 0, 0)).toBe(MAX_DELAY_MS);
  });

  // `retry_after_raises_the_wait_up_to_the_cap`.
  it('lets Retry-After raise the wait up to the cap, never shorten it', () => {
    expect(nextWait(10, 1, 1000, 0, 0)).toBe(1000);
    expect(nextWait(10, 1, 1000, 0, 1000)).toBeLessThanOrEqual(1500);
    expect(nextWait(10, 1, 3_600_000, 0, 0)).toBe(MAX_DELAY_MS);
    expect(nextWait(2000, 1, 1000, 0, 0)).toBe(2000);
  });

  it('stops at 60 s of waits, the last wait cut to what is left', () => {
    expect(nextWait(250, 1, undefined, MAX_TOTAL_WAIT_MS, 0)).toBeNull();
    expect(nextWait(250, 20, undefined, MAX_TOTAL_WAIT_MS - 7, 0)).toBe(7);
  });

  it('equals Rust for the default policy with fixed jitter and long requests', async () => {
    for (const [jitter, want] of [
      [0, [250, 500, 1000, 2000, 4000, 8000, 10000, 10000, 10000, 10000, 4250]],
      [1000, [375, 750, 1500, 3000, 6000, 12000, 15000, 15000, 6375]],
    ] as const) {
      const sleeps: number[] = [];
      let elapsed = 0;
      let attempts = 0;
      const err = await withRetry(
        () => {
          attempts++;
          elapsed += 45_000; // each request takes 45 s; that time is not part of the budget
          return Promise.reject(new HubNetworkError(ROUTE, true));
        },
        {
          attempts: 16,
          backoffMs: 250,
          jitter: () => jitter,
          sleep: ms => {
            sleeps.push(ms);
            elapsed += ms;
            return Promise.resolve();
          },
        }
      ).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(HubNetworkError);
      expect(sleeps).toEqual(want);
      expect(attempts).toBe(want.length + 1);
      expect(sleeps.reduce((a, b) => a + b, 0)).toBe(MAX_TOTAL_WAIT_MS);
      expect(elapsed).toBeGreaterThan(MAX_TOTAL_WAIT_MS * 5);
    }
  });

  it('stops at the attempt count, and never retries what is not retryable', async () => {
    let n = 0;
    const fail = () => {
      n++;
      return Promise.reject(new HubNetworkError(ROUTE, false));
    };
    const options = { attempts: 3, backoffMs: 1, sleep: () => Promise.resolve() };
    await expect(withRetry(fail, options)).rejects.toBeInstanceOf(HubNetworkError);
    expect(n).toBe(3);
    n = 0;
    const refuse = () => {
      n++;
      return Promise.reject(new HubHttpError(ROUTE, 400, ''));
    };
    await expect(withRetry(refuse, options)).rejects.toBeInstanceOf(HubHttpError);
    expect(n).toBe(1);
  });
});

describe('hub transport', () => {
  it('GETs and POSTs octets under /v1, with no redirect', async () => {
    const { fetchImpl, calls } = hub(() => ({ body: new Uint8Array([9]) }));
    const { transport } = transportWith(fetchImpl);
    expect(await transport.get(ROUTE)).toEqual(new Uint8Array([9]));
    expect(await transport.post(`${ROUTE}/close`, new Uint8Array([7, 7]))).toEqual(
      new Uint8Array([9])
    );
    expect(calls.map(c => [c.url, c.init?.method, c.init?.redirect])).toEqual([
      [`${HUB}${ROUTE}`, 'GET', 'error'],
      [`${HUB}${ROUTE}/close`, 'POST', 'error'],
    ]);
    expect(new Headers(calls[1].init?.headers).get('content-type')).toBe(
      'application/octet-stream'
    );
    await expect(transport.get('/explorer/v1/info')).rejects.toThrow(/not a \/v1 route/);
  });

  it('maps every hub code to HubApiError with its retryable flag', async () => {
    for (const code of HUB_ERROR_CODES) {
      const { fetchImpl } = hub(() => ({ status: 409, body: apiError(code) }));
      const { transport } = transportWith(fetchImpl);
      const err = await transport.post(ROUTE, new Uint8Array()).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(HubApiError);
      expect(hasHubErrorCode(err, code)).toBe(true);
      expect((err as HubApiError).retryable).toBe(
        ['Busy', 'InsufficientCustody', 'Unavailable'].includes(code)
      );
    }
  });

  it('keeps batch errors with an exact min, and refuses a malformed ApiError', async () => {
    const body = apiError('BatchRejected', {
      detail: 'x'.repeat(2000),
      batchErrors: [
        { position: 0, error: 'Quarantined' },
        { position: 3, error: 'CastAtBehind', min: '1781000000' },
      ],
    });
    const { fetchImpl } = hub(() => ({ status: 422, body }));
    const err = (await transportWith(fetchImpl)
      .transport.post(ROUTE, new Uint8Array())
      .catch((e: unknown) => e)) as HubApiError;
    expect(err.batchErrors).toEqual([
      { position: 0, error: 'Quarantined' },
      { position: 3, error: 'CastAtBehind', min: 1781000000 },
    ]);
    expect(err.detail).toHaveLength(512);

    for (const bad of [
      apiError('Nope' as HubErrorCode),
      apiError('BatchRejected', { batchErrors: [{ position: -1, error: 'Malformed' }] }),
      apiError('BatchRejected', { batchErrors: [{ position: 0, error: 'Other' as 'Malformed' }] }),
      apiError('BatchRejected', {
        batchErrors: [{ position: 0, error: 'CastAtBehind', min: '18446744073709551615' }],
      }),
    ]) {
      const bogus = hub(() => ({ status: 422, body: bad }));
      await expect(
        transportWith(bogus.fetchImpl).transport.post(ROUTE, new Uint8Array())
      ).rejects.toBeInstanceOf(HubDecodeError);
    }
  });

  it('answers HubHttpError for a body that is not an ApiError, retryable only 502-504', async () => {
    for (const [status, retryable] of [
      [400, false],
      [500, false],
      [502, true],
      [503, true],
      [504, true],
    ] as const) {
      const { fetchImpl } = hub(() => ({ status, body: 'é'.repeat(600) }));
      const err = (await transportWith(fetchImpl, { decodeApiError: undefined })
        .transport.post(ROUTE, new Uint8Array())
        .catch((e: unknown) => e)) as HubHttpError;
      expect(err).toBeInstanceOf(HubHttpError);
      expect(err).toMatchObject({ status, retryable });
      expect(Array.from(err.body)).toHaveLength(512);
    }
  });

  it('retries a GET on Busy and Unavailable only: 8 tries, Retry-After or 1 s, 60 s', async () => {
    const always = hub(() => busy('Busy'));
    const first = transportWith(always.fetchImpl);
    await expect(first.transport.get(ROUTE)).rejects.toMatchObject({ hubCode: 'Busy' });
    expect(always.calls).toHaveLength(8);
    expect(first.sleeps).toEqual(Array(7).fill(1000));

    const hinted = hub(n => (n < 3 ? busy('Unavailable', '3') : { body: new Uint8Array([1]) }));
    const second = transportWith(hinted.fetchImpl);
    await expect(second.transport.get(ROUTE)).resolves.toEqual(new Uint8Array([1]));
    expect(second.sleeps).toEqual([3000, 3000]);

    const long = hub(() => busy('Busy', '25'));
    const third = transportWith(long.fetchImpl);
    await expect(third.transport.get(ROUTE)).rejects.toMatchObject({ retryAfterMs: 25_000 });
    expect(third.sleeps).toEqual([25_000, 25_000]);

    for (const code of ['InsufficientCustody', 'NotFound'] as const) {
      const once = hub(() => busy(code));
      await expect(transportWith(once.fetchImpl).transport.get(ROUTE)).rejects.toMatchObject({
        hubCode: code,
      });
      expect(once.calls).toHaveLength(1);
    }
  });

  it('retries a POST under the policy only when asked, honouring Retry-After', async () => {
    const flaky = hub(n => (n < 3 ? busy('InsufficientCustody', '2') : { body: 'ok' }));
    const { transport, sleeps } = transportWith(flaky.fetchImpl);
    await expect(transport.post(ROUTE, new Uint8Array(), { retry: true })).resolves.toEqual(
      new TextEncoder().encode('ok')
    );
    expect(sleeps).toEqual([2000, 2000]);

    const once = hub(() => busy());
    await expect(
      transportWith(once.fetchImpl).transport.post(ROUTE, new Uint8Array())
    ).rejects.toMatchObject({ hubCode: 'Busy' });
    expect(once.calls).toHaveLength(1);

    const capped = hub(() => busy());
    await expect(
      transportWith(capped.fetchImpl).transport.post(ROUTE, new Uint8Array(), {
        retry: { attempts: 3 },
      })
    ).rejects.toMatchObject({ hubCode: 'Busy' });
    expect(capped.calls).toHaveLength(3);
  });

  it('caps bodies at 64 MiB or the route limit, declared or streamed', async () => {
    const declared = hub(() => ({ headers: { 'content-length': String(MAX_BODY_BYTES + 1) } }));
    await expect(transportWith(declared.fetchImpl).transport.get(ROUTE)).rejects.toBeInstanceOf(
      HubResponseTooLargeError
    );
    const streamed = hub(() => ({ body: new Uint8Array(8193) }));
    await expect(
      transportWith(streamed.fetchImpl).transport.get(ROUTE, { maxBytes: 8192 })
    ).rejects.toMatchObject({ limit: 8192, retryable: false });
    const exact = hub(() => ({ body: new Uint8Array(8192) }));
    await expect(
      transportWith(exact.fetchImpl).transport.get(ROUTE, { maxBytes: 8192 })
    ).resolves.toHaveLength(8192);
  });

  it('times out each request, body included', async () => {
    const stall = (() =>
      Promise.resolve(
        new Response(new ReadableStream({ pull: () => new Promise(() => undefined) }))
      )) as typeof fetch;
    const { transport } = transportWith(stall, { timeouts: { requestMs: 20 } });
    await expect(transport.get(ROUTE)).rejects.toMatchObject({
      code: 'HUB_NETWORK',
      timedOut: true,
    });
    const submit = transportWith(stall, { timeouts: { requestMs: 60_000, submitMs: 20 } });
    await expect(
      submit.transport.post(ROUTE, new Uint8Array(), { timeoutMs: 20 })
    ).rejects.toMatchObject({ timedOut: true });
  });

  it('logs routes, codes and waits, never the hub detail or body text', async () => {
    const canary = 'CANARY-detail-41c9';
    const { logger, text } = recordingLogger();
    const api = hub(() => ({ ...busy(), body: apiError('Busy', { detail: canary }) }));
    const err = await transportWith(api.fetchImpl, { logger })
      .transport.get(ROUTE)
      .catch((e: unknown) => e);
    expect((err as HubApiError).detail).toBe(canary);
    expect((err as Error).message).not.toContain(canary);
    const http = hub(() => ({ status: 500, body: canary }));
    const plain = await transportWith(http.fetchImpl, { logger, decodeApiError: undefined })
      .transport.get(ROUTE)
      .catch((e: unknown) => e);
    expect((plain as HubHttpError).body).toBe(canary);
    expect((plain as Error).message).not.toContain(canary);
    expect(text()).toContain(ROUTE);
    expect(text()).toContain('Busy');
    expect(text()).not.toContain(canary);
  });
});

describe('cancellation', () => {
  afterEach(() => vi.useRealTimers());

  it('an abort at each await rejects with its reason and leaves no timer behind', async () => {
    vi.useFakeTimers();
    const reason = new Error('user cancelled');

    // In flight: the request.
    const hang = ((_: unknown, init?: RequestInit) =>
      new Promise((_resolve, reject) =>
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')))
      )) as typeof fetch;
    const inFlight = new AbortController();
    const a = new HubTransport({ hubUrl: HUB, fetch: hang }).get(ROUTE, {
      signal: inFlight.signal,
    });
    inFlight.abort(reason);
    await expect(a).rejects.toBe(reason);
    expect(vi.getTimerCount()).toBe(0);

    // Reading the body.
    let signalOfBody: AbortSignal | undefined;
    const slowBody = ((_: unknown, init?: RequestInit) => {
      signalOfBody = init?.signal ?? undefined;
      const body = new ReadableStream({
        start(controller) {
          signalOfBody?.addEventListener('abort', () => controller.error(new Error('aborted')));
        },
      });
      return Promise.resolve(new Response(body));
    }) as typeof fetch;
    const reading = new AbortController();
    const b = new HubTransport({ hubUrl: HUB, fetch: slowBody }).get(ROUTE, {
      signal: reading.signal,
    });
    await vi.advanceTimersByTimeAsync(1);
    reading.abort(reason);
    await expect(b).rejects.toBe(reason);
    expect(vi.getTimerCount()).toBe(0);

    // Waiting between tries, GET and POST.
    for (const post of [false, true]) {
      const busyHub = hub(() => busy('Busy', '5'));
      const waiting = new AbortController();
      const t = new HubTransport({ hubUrl: HUB, fetch: busyHub.fetchImpl, decodeApiError });
      const c = post
        ? t.post(ROUTE, new Uint8Array(), { retry: true, signal: waiting.signal })
        : t.get(ROUTE, { signal: waiting.signal });
      await vi.advanceTimersByTimeAsync(1);
      expect(vi.getTimerCount()).toBe(1);
      waiting.abort(reason);
      await expect(c).rejects.toBe(reason);
      expect(vi.getTimerCount()).toBe(0);
      expect(busyHub.calls).toHaveLength(1);
    }

    // Already aborted: nothing is sent.
    const none = hub(() => ({}));
    const done = new AbortController();
    done.abort(reason);
    await expect(
      new HubTransport({ hubUrl: HUB, fetch: none.fetchImpl }).post(ROUTE, new Uint8Array(), {
        signal: done.signal,
        retry: true,
      })
    ).rejects.toBe(reason);
    expect(none.calls).toHaveLength(0);
  });
});
