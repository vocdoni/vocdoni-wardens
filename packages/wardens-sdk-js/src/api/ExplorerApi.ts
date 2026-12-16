import { BaseService, type BaseServiceConfig } from '../core/BaseService';
import { WardensInputError, WardensResponseError } from '../core/errors';
import { isDecimalString } from '../utils/decimal';
import { isId, normalizeHex, normalizeId } from '../utils/hex';
import {
  ELECTION_STATES,
  type Ballot,
  type BatchBallotList,
  type BatchDetail,
  type BatchList,
  type ComplaintList,
  type ElectionDetail,
  type ElectionList,
  type ElectionListParams,
  type ElectionResult,
  type ExclusionList,
  type HubInfo,
  type PageParams,
  type SearchResult,
  type WardenList,
} from './types';

/** Path prefix of the JSON explorer API on a hub. */
export const EXPLORER_API_PREFIX = '/explorer/v1';

/** Options of one call. */
export interface CallOptions {
  signal?: AbortSignal;
}

// The hub answers 400 to these; refusing them here saves the round trip and names the argument.
const pageQuery = ({ page, limit }: PageParams = {}) => {
  if (page !== undefined && (!Number.isInteger(page) || page < 0 || page > 0xffffffff)) {
    throw new WardensInputError('page must be an integer from 0');
  }
  if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 100)) {
    throw new WardensInputError('limit must be an integer from 1 to 100');
  }
  return { page, limit };
};

const batchNumber = (batchNo: number) => {
  if (!Number.isInteger(batchNo) || batchNo < 0) {
    throw new WardensInputError('batchNo must be an integer from 0');
  }
  return batchNo;
};

// A u64 that arrived as a JSON number may already have lost digits; never pass it on.
const requireDecimals = (values: unknown, what: string) => {
  if (!Array.isArray(values) || !values.every(isDecimalString)) {
    throw new WardensResponseError(`${what} is not a list of canonical decimal strings`);
  }
};

const requireDecimal = (value: unknown, what: string) => {
  if (!isDecimalString(value)) {
    throw new WardensResponseError(`${what} is not a canonical decimal string`);
  }
};

type Getter = <T>(path: string, params?: object, options?: CallOptions) => Promise<T>;

/** The election routes: `sdk.api.elections`. */
export class ElectionsApi {
  constructor(private readonly request: Getter) {}

  /** Summaries, newest first, optionally of one state or one organizer. */
  async list(params: ElectionListParams = {}, options?: CallOptions): Promise<ElectionList> {
    if (params.state !== undefined && !ELECTION_STATES.includes(params.state)) {
      throw new WardensInputError(`unknown election state: ${String(params.state)}`);
    }
    const organizer =
      params.organizer === undefined ? undefined : normalizeHex(params.organizer, 'organizer');
    const list = await this.request<ElectionList>(
      '/elections',
      { ...pageQuery(params), state: params.state, organizer },
      options
    );
    list.elections.forEach(e => requireDecimal(e.maxValue, 'maxValue'));
    return list;
  }

  /** One election: its summary, signed params, committee, log heads and counts. */
  async get(electionId: string, options?: CallOptions): Promise<ElectionDetail> {
    const detail = await this.request<ElectionDetail>(
      `/elections/${id(electionId)}`,
      undefined,
      options
    );
    requireDecimal(detail.maxValue, 'maxValue');
    return detail;
  }

  /** The election's log entries, by batch number. */
  batches(electionId: string, params?: PageParams, options?: CallOptions): Promise<BatchList> {
    return this.request(`/elections/${id(electionId)}/batches`, pageQuery(params), options);
  }

  /** One log entry with its certificate's signer indices. */
  batch(electionId: string, batchNo: number, options?: CallOptions): Promise<BatchDetail> {
    return this.request(
      `/elections/${id(electionId)}/batches/${batchNumber(batchNo)}`,
      undefined,
      options
    );
  }

  /** The packages of one batch, by position. */
  batchBallots(
    electionId: string,
    batchNo: number,
    params?: PageParams,
    options?: CallOptions
  ): Promise<BatchBallotList> {
    return this.request(
      `/elections/${id(electionId)}/batches/${batchNumber(batchNo)}/ballots`,
      pageQuery(params),
      options
    );
  }

  /** What the hub reports about one package; `status: 'unknown'` for a digest it does not hold. */
  ballot(electionId: string, pkgDigest: string, options?: CallOptions): Promise<Ballot> {
    return this.request(
      `/elections/${id(electionId)}/ballots/${normalizeId(pkgDigest, 'package digest')}`,
      undefined,
      options
    );
  }

  /** The tally, partial sums and, for a verified election, the freeze. */
  async result(electionId: string, options?: CallOptions): Promise<ElectionResult> {
    const result = await this.request<ElectionResult>(
      `/elections/${id(electionId)}/result`,
      undefined,
      options
    );
    if (result.tally !== null) requireDecimals(result.tally, 'tally');
    (result.partials ?? []).forEach(p => requireDecimals(p.sums, `sums of partial ${p.index}`));
    return result;
  }

  /** Digests of the excluded packages. */
  exclusions(
    electionId: string,
    params?: PageParams,
    options?: CallOptions
  ): Promise<ExclusionList> {
    return this.request(`/elections/${id(electionId)}/exclusions`, pageQuery(params), options);
  }

  /** Complaints whose package is logged. */
  complaints(
    electionId: string,
    params?: PageParams,
    options?: CallOptions
  ): Promise<ComplaintList> {
    return this.request(`/elections/${id(electionId)}/complaints`, pageQuery(params), options);
  }
}

const id = (electionId: string) => normalizeId(electionId, 'election id');

/** The registry route: `sdk.api.wardens`. */
export class WardensApi {
  constructor(private readonly request: Getter) {}

  /** The hub's registry. Informational: a verifier never takes its trust anchor from here. */
  list(params?: PageParams, options?: CallOptions): Promise<WardenList> {
    return this.request('/wardens', pageQuery(params), options);
  }
}

/** Typed client of a hub's read-only JSON explorer API: `sdk.api`. */
export class ExplorerApi extends BaseService {
  readonly elections: ElectionsApi;
  readonly wardens: WardensApi;

  constructor(hubUrl: string, config?: BaseServiceConfig) {
    super(`${hubUrl.replace(/\/+$/, '')}${EXPLORER_API_PREFIX}`, config);
    const get = <T>(path: string, params?: object, options?: CallOptions) =>
      this.get<T>({ path, params: params as Record<string, string | number>, ...options });
    this.elections = new ElectionsApi(get);
    this.wardens = new WardensApi(get);
  }

  /** Versions, whether the hub is a verified one, and counts of wardens and elections. */
  info(options?: CallOptions): Promise<HubInfo> {
    return this.get({ path: '/info', ...options });
  }

  /**
   * Resolves an election id, or `<electionId>/<pkgDigest>`. The hub has no search by voter,
   * by digest alone or by partial id, so anything else is refused here.
   */
  search(query: string, options?: CallOptions): Promise<SearchResult> {
    const q = parseSearchQuery(query);
    if (!q) {
      throw new WardensInputError('search takes an election id, or <electionId>/<pkgDigest>');
    }
    return this.get({ path: '/search', params: { q }, ...options });
  }

  /** The hub's OpenAPI 3.1 document. */
  openapi(options?: CallOptions): Promise<Record<string, unknown>> {
    return this.get({ path: '/openapi.json', ...options });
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
