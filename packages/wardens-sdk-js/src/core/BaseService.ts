import { ExplorerErrorCode, WardensApiError, WardensNetworkError } from './errors';

type QueryValue = string | number | boolean | null | undefined;

/** One GET of a {@link BaseService}. */
export interface RequestConfig {
  path: string;
  params?: Record<string, QueryValue>;
  signal?: AbortSignal;
  timeoutMs?: number;
}

/** How a {@link BaseService} talks HTTP. */
export interface BaseServiceConfig {
  /** Replaces the global `fetch`. */
  fetch?: typeof fetch;
  /** Longest wait for one answer, in ms. Default 30 s. */
  timeoutMs?: number;
  /** How often a busy answer (503, code 5030) is retried after its `Retry-After`. Default 2. */
  busyRetries?: number;
  /** Longest single wait before a busy retry, in ms. Default 5 s. */
  maxRetryDelayMs?: number;
}

const DEFAULT_TIMEOUT_MS = 30_000;

/** A read-only JSON client of one base URL. Every answer, errors included, is `application/json`. */
export class BaseService {
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly busyRetries: number;
  private readonly maxRetryDelayMs: number;
  private readonly baseUrl: string;

  constructor(baseUrl: string, config: BaseServiceConfig = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    if (config.fetch) {
      this.fetchImpl = config.fetch;
    } else if (typeof globalThis.fetch === 'function') {
      // Looked up per call, so a fetch replaced after construction (tests, mocks) is honoured.
      this.fetchImpl = (input, init) => globalThis.fetch(input, init);
    } else {
      throw new Error('Global fetch is not available; pass `fetch` in the configuration.');
    }
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.busyRetries = config.busyRetries ?? 2;
    this.maxRetryDelayMs = config.maxRetryDelayMs ?? 5_000;
  }

  /** The base URL requests are resolved against. */
  public getBaseUrl(): string {
    return this.baseUrl;
  }

  /** The full URL of a path with its query; `undefined` and `null` parameters are left out. */
  public urlOf(path: string, params?: Record<string, QueryValue>): string {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params ?? {})) {
      if (value !== undefined && value !== null) query.append(key, String(value));
    }
    const qs = query.toString();
    return `${this.baseUrl}/${path.replace(/^\/+/, '')}${qs ? `?${qs}` : ''}`;
  }

  protected async get<T>(config: RequestConfig): Promise<T> {
    const url = this.urlOf(config.path, config.params);
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.once<T>(url, config);
      } catch (err) {
        const retry = err instanceof WardensApiError && err.busy && attempt < this.busyRetries;
        if (!retry) throw err;
        const wait = Math.min((err.retryAfter ?? 1) * 1000, this.maxRetryDelayMs);
        await this.sleep(wait, config.signal, url);
      }
    }
  }

  private async once<T>(url: string, config: RequestConfig): Promise<T> {
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, config.timeoutMs ?? this.timeoutMs);
    const onAbort = () => controller.abort();
    if (config.signal?.aborted) controller.abort();
    config.signal?.addEventListener('abort', onAbort, { once: true });

    let response: Response;
    let text: string;
    try {
      // The API never redirects; following one would send the reader's lookups to another host.
      response = await this.fetchImpl(url, {
        method: 'GET',
        headers: { Accept: 'application/json' },
        signal: controller.signal,
        redirect: 'error',
      });
      text = await response.text();
    } catch {
      if (timedOut) throw new WardensNetworkError('timeout', url);
      if (config.signal?.aborted) throw new WardensNetworkError('aborted', url);
      throw new WardensNetworkError('unreachable', url);
    } finally {
      clearTimeout(timer);
      config.signal?.removeEventListener('abort', onAbort);
    }

    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      throw new WardensNetworkError('notAHub', url, `HTTP ${response.status} without a JSON body`);
    }
    if (!response.ok) throw this.apiError(response, body, url);
    if (body === null || typeof body !== 'object') {
      throw new WardensNetworkError('notAHub', url, 'the body is not a JSON object');
    }
    return body as T;
  }

  private apiError(response: Response, body: unknown, url: string): Error {
    const { error, code } = (body ?? {}) as { error?: unknown; code?: unknown };
    if (typeof error !== 'string' || typeof code !== 'number') {
      return new WardensNetworkError('notAHub', url, `HTTP ${response.status}`);
    }
    const header = response.headers.get('Retry-After');
    const seconds = header !== null && /^\d+$/.test(header.trim()) ? Number(header) : undefined;
    const retryAfter = code === ExplorerErrorCode.Busy ? (seconds ?? 1) : seconds;
    return new WardensApiError(error, code, response.status, retryAfter);
  }

  private sleep(ms: number, signal: AbortSignal | undefined, url: string): Promise<void> {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(new WardensNetworkError('aborted', url));
      const onAbort = () => {
        clearTimeout(timer);
        reject(new WardensNetworkError('aborted', url));
      };
      const timer = setTimeout(() => {
        signal?.removeEventListener('abort', onAbort);
        resolve();
      }, ms);
      signal?.addEventListener('abort', onAbort, { once: true });
    });
  }
}
