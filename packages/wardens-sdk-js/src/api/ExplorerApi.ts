import {
  DEFAULT_TIMEOUTS,
  resolveFetch,
  silentLogger,
  type CallOptions,
  type Logger,
} from '../config';
import {
  ConfigError,
  ExplorerApiError,
  ExplorerErrorCode,
  HubDecodeError,
  HubHttpError,
  InvalidInputError,
} from '../errors';
import { exchange, getWithRetry, retryAfterMs, sleep as realSleep, type Sleep } from '../hub/http';
import { requireSafeUint, requireU32 } from '../integers';
import type { MetadataDocument } from '../metadata';
import type { Hex } from '../types';
import { isDecimalString } from '../utils/decimal';
import { isId, normalizeHex, normalizeId } from '../utils/hex';
import { normalizeHubUrl } from '../utils/url';
import {
  ELECTION_STATES,
  type BallotDetail,
  type BallotSummary,
  type BatchDetail,
  type BatchSummary,
  type ComplaintSummary,
  type ElectionActivity,
  type ElectionDetail,
  type ElectionsQuery,
  type ElectionSummary,
  type Exclusion,
  type GroupDetail,
  type HubInfo,
  type Page,
  type PageQuery,
  type ResultDetail,
  type SearchHit,
  type WardenInfo,
} from './types';

/** Path prefix of the JSON explorer API on a hub. */
export const EXPLORER_API_PREFIX = '/explorer/v1';
/** The hub's own cap on an explorer answer; a larger one is refused unread. */
export const MAX_EXPLORER_BODY_BYTES = 1024 * 1024;

export interface ExplorerApiOptions {
  hubUrl: string;
  fetch?: typeof fetch;
  /** Each request, body included. Default 60_000. */
  timeoutMs?: number;
  logger?: Logger;
  /** Test seam: the wait between busy retries. */
  sleep?: Sleep;
  /** What `elections.metadata` checks a description with, e.g. `openMetadata`; `sdk.api` has one. */
  openMetadata?: MetadataOpener;
}

/**
 * Binds a description's bytes to an election, its params as served and the ballot policy the
 * hub serves for it (`openMetadata`).
 */
export type MetadataOpener = (
  bytes: Uint8Array,
  paramsHex: Hex,
  electionId: Hex,
  options?: CallOptions
) => Promise<MetadataDocument>;

type Query = Record<string, string | number | undefined>;

// The hub answers 400 to these; refusing them here names the argument and saves the trip.
const pageQuery = ({ page, limit }: PageQuery = {}): Query => ({
  page: page === undefined ? undefined : requireU32(page, 'page'),
  limit: limit === undefined ? undefined : requireSafeUint(limit, 'limit', { min: 1, max: 100 }),
});

const id = (value: Hex, what = 'election id') => {
  if (typeof value !== 'string') throw new InvalidInputError('hex', `${what} is not hex`);
  return normalizeId(value, what);
};

const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Typed client of a hub's read-only JSON explorer API: `sdk.api`. Usable before `init()`. */
export class ExplorerApi {
  /** The hub's base URL, normalized. */
  readonly hubUrl: string;
  readonly elections: ElectionsApi;
  readonly wardens: WardensApi;
  readonly groups: GroupsApi;
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly logger: Logger;
  private readonly wait: Sleep;

  constructor(options: ExplorerApiOptions) {
    try {
      this.hubUrl = normalizeHubUrl(options.hubUrl);
    } catch (err) {
      throw new ConfigError(err instanceof Error ? err.message : 'hubUrl is invalid');
    }
    this.baseUrl = this.hubUrl + EXPLORER_API_PREFIX;
    this.fetchImpl = resolveFetch(options.fetch);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUTS.requestMs;
    this.logger = options.logger ?? silentLogger;
    this.wait = options.sleep ?? realSleep;
    const get = <T>(path: string, query?: Query, call?: CallOptions, raw?: boolean) =>
      this.request<T>(path, query, call, raw);
    this.elections = new ElectionsApi(get, options.openMetadata);
    this.wardens = new WardensApi(get);
    this.groups = new GroupsApi(get);
  }

  /** Versions and counts of wardens and elections. */
  async info(options?: CallOptions): Promise<HubInfo> {
    const info = await this.request<HubInfo>('/info', undefined, options);
    const route = `${EXPLORER_API_PREFIX}/info`;
    if (!isObject(info.elections)) throw new HubDecodeError(route, 'elections is not an object');
    for (const key of ['protocolVersion', 'envelopeVersion'] as const) {
      if (!Number.isSafeInteger(info[key]))
        throw new HubDecodeError(route, `${key} is not a number`);
    }
    return info;
  }

  /**
   * Resolves an election id, or `<electionId>/<pkgDigest>`. The hub has no search by voter, by
   * digest alone or by partial id, so anything else is refused here.
   */
  async search(q: string, options?: CallOptions): Promise<SearchHit[]> {
    const canonical = parseSearchQuery(q);
    if (canonical === null) {
      throw new InvalidInputError(
        'search',
        'search takes an election id, or <electionId>/<pkgDigest>'
      );
    }
    const { hits } = await this.request<{ hits: SearchHit[] }>(
      '/search',
      { q: canonical },
      options
    );
    if (!Array.isArray(hits)) throw new HubDecodeError('/search', 'hits is not a list');
    return hits;
  }

  /** The hub's OpenAPI 3.1 document. */
  openapi(options?: CallOptions): Promise<Record<string, unknown>> {
    return this.request('/openapi.json', undefined, options);
  }

  /** The full URL of a path with its query; `undefined` parameters are left out. */
  urlOf(path: string, query?: Query): string {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(query ?? {})) {
      if (value !== undefined) params.append(key, String(value));
    }
    const qs = params.toString();
    return `${this.baseUrl}${path}${qs ? `?${qs}` : ''}`;
  }

  /** A GET; code 5030 is retried after `Retry-After`, at most 8 tries and 60 s of waits. */
  private request<T>(
    path: string,
    query?: Query,
    options: CallOptions = {},
    raw = false
  ): Promise<T> {
    const route = EXPLORER_API_PREFIX + path;
    const url = this.urlOf(path, query);
    const busy = (err: unknown) =>
      err instanceof ExplorerApiError && err.busy
        ? err.retryAfter === undefined
          ? undefined
          : err.retryAfter * 1000
        : false;
    const onRetry = (_err: unknown, waitMs: number, attempt: number) =>
      this.logger.warn('explorer busy, retrying', { route, attempt, waitMs });
    return getWithRetry(
      () => this.once<T>(route, url, options.signal, raw),
      busy,
      this.wait,
      options.signal,
      onRetry
    );
  }

  // `raw`: the 200 body's bytes, for a document whose hash is checked.
  private async once<T>(route: string, url: string, signal?: AbortSignal, raw = false): Promise<T> {
    const started = Date.now();
    const res = await exchange(
      this.fetchImpl,
      url,
      { method: 'GET', headers: { Accept: 'application/json' } },
      { route, timeoutMs: this.timeoutMs, maxBytes: MAX_EXPLORER_BODY_BYTES, signal }
    );
    this.logger.debug('explorer answer', {
      route,
      status: res.status,
      bytes: res.body.length,
      durationMs: Date.now() - started,
    });
    const text = new TextDecoder().decode(res.body);
    let body: unknown;
    try {
      body = JSON.parse(text);
    } catch {
      body = undefined;
    }
    const ok = res.status >= 200 && res.status < 300;
    if (!ok) {
      const { error, code } = isObject(body) ? body : {};
      const hint = retryAfterMs(res.headers);
      if (typeof error !== 'string' || !Number.isInteger(code)) {
        throw new HubHttpError(route, res.status, text, hint);
      }
      const apiCode = code as number;
      const retryAfter =
        hint !== undefined ? hint / 1000 : apiCode === ExplorerErrorCode.Busy ? 1 : undefined;
      throw new ExplorerApiError({ apiCode, status: res.status, detail: error, retryAfter });
    }
    if (raw) return res.body as T;
    if (!isObject(body)) throw new HubDecodeError(route, 'not a JSON object');
    return body as T;
  }
}

type Getter = <T>(path: string, query?: Query, options?: CallOptions, raw?: boolean) => Promise<T>;

// A route or document a hub before schema 17 lacks (4044), or a missing description (4046).
const absent = (err: unknown, ...codes: number[]) =>
  err instanceof ExplorerApiError && [4044, ...codes].includes(err.apiCode);

// A u64 that arrived as a JSON number may already have lost digits; never pass it on.
const requireDecimal = (route: string, value: unknown, what: string) => {
  if (!isDecimalString(value)) throw new HubDecodeError(route, `${what} is not a decimal string`);
};

// A page the explorer renders: its list and its pagination, so a wrong shape fails here, typed.
const requirePage = <K extends string, T>(route: string, page: Page<K, T>, key: K): Page<K, T> => {
  if (!Array.isArray(page[key])) throw new HubDecodeError(route, `${key} is not a list`);
  if (!isObject(page.pagination)) throw new HubDecodeError(route, 'pagination is not an object');
  return page;
};

const requireDecimals = (route: string, values: unknown, what: string) => {
  if (!Array.isArray(values)) throw new HubDecodeError(route, `${what} is not a list`);
  values.forEach(v => requireDecimal(route, v, what));
};

/** The election routes: `sdk.api.elections`. */
export class ElectionsApi {
  constructor(
    private readonly fetchJson: Getter,
    private readonly open?: MetadataOpener
  ) {}

  /** Summaries, newest first, optionally of one state or one organizer. */
  async list(
    query: ElectionsQuery = {},
    options?: CallOptions
  ): Promise<Page<'elections', ElectionSummary>> {
    if (query.state !== undefined && !ELECTION_STATES.includes(query.state)) {
      throw new InvalidInputError('state', 'unknown election state');
    }
    const organizer =
      query.organizer === undefined ? undefined : normalizeHex(query.organizer, 'organizer');
    const warden = query.warden === undefined ? undefined : id(query.warden, 'warden id');
    const page = await this.fetchJson<Page<'elections', ElectionSummary>>(
      '/elections',
      { ...pageQuery(query), state: query.state, organizer, warden },
      options
    );
    requirePage('/explorer/v1/elections', page, 'elections');
    page.elections.forEach(e => requireDecimal('/explorer/v1/elections', e.maxValue, 'maxValue'));
    return page;
  }

  /** One election: its summary, signed params, committee, log heads and counts. */
  async get(electionId: Hex, options?: CallOptions): Promise<ElectionDetail> {
    const path = `/elections/${id(electionId)}`;
    const detail = await this.fetchJson<ElectionDetail>(path, undefined, options);
    requireDecimal(EXPLORER_API_PREFIX + path, detail.maxValue, 'maxValue');
    requireDecimal(EXPLORER_API_PREFIX + path, detail.params?.maxValue, 'params.maxValue');
    return detail;
  }

  /**
   * The election's stored description, unchecked: `null` without one (or on a hub that has
   * none). Never show it before `openMetadata` binds it to the election.
   */
  async metadataBytes(electionId: Hex, options?: CallOptions): Promise<Uint8Array | null> {
    try {
      return await this.fetchJson<Uint8Array>(
        `/elections/${id(electionId)}/metadata`,
        undefined,
        options,
        true
      );
    } catch (err) {
      if (absent(err, 4046)) return null;
      throw err;
    }
  }

  /**
   * The description, bound by the `openMetadata` option to the params and the ballot policy the
   * hub serves (`sdk.api` has it; without it, `ConfigError`). `null` without one; a mismatch
   * throws `VerificationError` `metadata_mismatch`, never shown.
   */
  async metadata(electionId: Hex, options?: CallOptions): Promise<MetadataDocument | null> {
    if (this.open === undefined) {
      throw new ConfigError('elections.metadata needs the openMetadata option');
    }
    const eid = id(electionId);
    const bytes = await this.metadataBytes(eid, options);
    if (bytes === null) return null;
    const { paramsHex } = await this.get(eid, options);
    return this.open(bytes, paramsHex, eid, options);
  }

  /** Logged packages per time bucket (1 to 96, default 48); `null` on a hub without the route. */
  async activity(
    electionId: Hex,
    query: { buckets?: number } = {},
    options?: CallOptions
  ): Promise<ElectionActivity | null> {
    const buckets =
      query.buckets === undefined
        ? undefined
        : requireSafeUint(query.buckets, 'buckets', { min: 1, max: 96 });
    try {
      return await this.fetchJson<ElectionActivity>(
        `/elections/${id(electionId)}/activity`,
        { buckets },
        options
      );
    } catch (err) {
      if (absent(err)) return null;
      throw err;
    }
  }

  /** The election's log entries, by batch number. */
  async batches(
    electionId: Hex,
    query?: PageQuery,
    options?: CallOptions
  ): Promise<Page<'batches', BatchSummary>> {
    const path = `/elections/${id(electionId)}/batches`;
    const page = await this.fetchJson<Page<'batches', BatchSummary>>(
      path,
      pageQuery(query),
      options
    );
    return requirePage(EXPLORER_API_PREFIX + path, page, 'batches');
  }

  /** One log entry with its certificate's signer indices. */
  async batch(electionId: Hex, batchNo: number, options?: CallOptions): Promise<BatchDetail> {
    const path = `/elections/${id(electionId)}/batches/${requireU32(batchNo, 'batchNo')}`;
    const batch = await this.fetchJson<BatchDetail>(path, undefined, options);
    if (!Array.isArray(batch.signerIndices)) {
      throw new HubDecodeError(EXPLORER_API_PREFIX + path, 'signerIndices is not a list');
    }
    return batch;
  }

  /** The packages of one batch, by position. */
  async batchBallots(
    electionId: Hex,
    batchNo: number,
    query?: PageQuery,
    options?: CallOptions
  ): Promise<Page<'ballots', BallotSummary>> {
    const path = `/elections/${id(electionId)}/batches/${requireU32(batchNo, 'batchNo')}/ballots`;
    const page = await this.fetchJson<Page<'ballots', BallotSummary>>(
      path,
      pageQuery(query),
      options
    );
    return requirePage(EXPLORER_API_PREFIX + path, page, 'ballots');
  }

  /**
   * What the hub reports about one package: a union on `status` (`unknown` for a digest it does
   * not hold). The answer does not repeat the digest asked for.
   */
  async ballot(electionId: Hex, pkgDigest: Hex, options?: CallOptions): Promise<BallotDetail> {
    const path = `/elections/${id(electionId)}/ballots/${id(pkgDigest, 'package digest')}`;
    const ballot = await this.fetchJson<BallotDetail>(path, undefined, options);
    if (ballot.status === 'logged')
      requireDecimal(EXPLORER_API_PREFIX + path, ballot.weight, 'weight');
    return ballot;
  }

  /** The tally, partial sums and the freeze. */
  async result(electionId: Hex, options?: CallOptions): Promise<ResultDetail> {
    const path = `/elections/${id(electionId)}/result`;
    const route = EXPLORER_API_PREFIX + path;
    const result = await this.fetchJson<ResultDetail>(path, undefined, options);
    if (result.tally !== null) requireDecimals(route, result.tally, 'tally');
    if (!Array.isArray(result.partials)) throw new HubDecodeError(route, 'partials is not a list');
    result.partials.forEach(p => requireDecimals(route, p.sums, 'partial sums'));
    return result;
  }

  /** The excluded packages; empty before the exclusion set exists. */
  async exclusions(
    electionId: Hex,
    query?: PageQuery,
    options?: CallOptions
  ): Promise<Page<'exclusions', Exclusion>> {
    const path = `/elections/${id(electionId)}/exclusions`;
    const page = await this.fetchJson<Page<'exclusions', Exclusion>>(
      path,
      pageQuery(query),
      options
    );
    return requirePage(EXPLORER_API_PREFIX + path, page, 'exclusions');
  }

  /** Complaints whose package is logged. */
  async complaints(
    electionId: Hex,
    query?: PageQuery,
    options?: CallOptions
  ): Promise<Page<'complaints', ComplaintSummary>> {
    const path = `/elections/${id(electionId)}/complaints`;
    const page = await this.fetchJson<Page<'complaints', ComplaintSummary>>(
      path,
      pageQuery(query),
      options
    );
    return requirePage(EXPLORER_API_PREFIX + path, page, 'complaints');
  }
}

/** The registry route: `sdk.api.wardens`. */
export class WardensApi {
  constructor(private readonly fetchJson: Getter) {}

  /** The hub's registry. Informational: a verifier never takes its trust anchor from here. */
  async list(query?: PageQuery, options?: CallOptions): Promise<Page<'wardens', WardenInfo>> {
    const page = await this.fetchJson<Page<'wardens', WardenInfo>>(
      '/wardens',
      pageQuery(query),
      options
    );
    return requirePage(`${EXPLORER_API_PREFIX}/wardens`, page, 'wardens');
  }

  /** One registered warden; `null` when the hub does not know it or lacks the route. */
  async get(wardenId: Hex, options?: CallOptions): Promise<WardenInfo | null> {
    try {
      return await this.fetchJson<WardenInfo>(
        `/wardens/${id(wardenId, 'warden id')}`,
        undefined,
        options
      );
    } catch (err) {
      if (absent(err, 4045)) return null;
      throw err;
    }
  }
}

/** The group route: `sdk.api.groups`. */
export class GroupsApi {
  constructor(private readonly fetchJson: Getter) {}

  /**
   * Every manifest and amendment the hub holds for the group, unchecked: `null` when it holds
   * none (or lacks the route). Follow only the manifest whose digest the link pinned, after
   * `openGroup` checked its signature.
   */
  async get(groupId: Hex, options?: CallOptions): Promise<GroupDetail | null> {
    try {
      return await this.fetchJson<GroupDetail>(
        `/groups/${id(groupId, 'group id')}`,
        undefined,
        options
      );
    } catch (err) {
      if (absent(err, 4048)) return null;
      throw err;
    }
  }
}

/** The canonical form of a search query, or `null` when the hub would refuse it. */
export const parseSearchQuery = (query: string): string | null => {
  const parts = String(query ?? '')
    .trim()
    .split('/');
  if (parts.length < 1 || parts.length > 2 || !parts.every(isId)) return null;
  return parts.map(p => normalizeId(p)).join('/');
};
