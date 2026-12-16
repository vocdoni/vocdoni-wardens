import {
  ExplorerErrorCode,
  WardensApiError,
  WardensInputError,
  WardensNetworkError,
  WardensResponseError,
  WardensSDK,
  parseSearchQuery,
} from '../../src';
import { fakeFetch, ID_A, ID_B, pagination, summary } from '../helpers/fakeHub';

const HUB = 'http://hub.test:8700';
const sdkWith = (fetchImpl: typeof fetch, extra = {}) =>
  new WardensSDK({ hubUrl: `${HUB}/`, fetch: fetchImpl, ...extra });

describe('explorer API client', () => {
  it('builds every route under /explorer/v1 with page and limit', async () => {
    const { fetchImpl, urls } = fakeFetch(url =>
      url.pathname.endsWith('/result')
        ? { body: { tally: null, partials: [] } }
        : { body: { elections: [], hits: [], ...summary(), pagination: pagination() } }
    );
    const { api } = sdkWith(fetchImpl);
    await api.info();
    await api.elections.list({ page: 2, limit: 50, state: 'ready', organizer: '0xABCD' });
    await api.elections.get(`0x${ID_A.toUpperCase()}`);
    await api.elections.batches(ID_A, { page: 1 });
    await api.elections.batch(ID_A, 7);
    await api.elections.batchBallots(ID_A, 7, { limit: 100 });
    await api.elections.ballot(ID_A, ID_B);
    await api.elections.result(ID_A);
    await api.elections.exclusions(ID_A);
    await api.elections.complaints(ID_A, { page: 0, limit: 1 });
    await api.wardens.list({ limit: 5 });
    await api.search(`${ID_A}/${ID_B}`);

    const base = `${HUB}/explorer/v1`;
    expect(urls).toEqual([
      `${base}/info`,
      `${base}/elections?page=2&limit=50&state=ready&organizer=abcd`,
      `${base}/elections/${ID_A}`,
      `${base}/elections/${ID_A}/batches?page=1`,
      `${base}/elections/${ID_A}/batches/7`,
      `${base}/elections/${ID_A}/batches/7/ballots?limit=100`,
      `${base}/elections/${ID_A}/ballots/${ID_B}`,
      `${base}/elections/${ID_A}/result`,
      `${base}/elections/${ID_A}/exclusions`,
      `${base}/elections/${ID_A}/complaints?page=0&limit=1`,
      `${base}/wardens?limit=5`,
      `${base}/search?q=${ID_A}%2F${ID_B}`,
    ]);
  });

  it('refuses parameters the hub would answer 400 to, without a request', async () => {
    const { fetchImpl, urls } = fakeFetch(() => ({ body: {} }));
    const { api } = sdkWith(fetchImpl);
    const bad: (() => Promise<unknown>)[] = [
      () => api.elections.list({ page: -1 }),
      () => api.elections.list({ page: 1.5 }),
      () => api.elections.list({ limit: 0 }),
      () => api.elections.list({ limit: 101 }),
      () => api.elections.list({ state: 'open' as never }),
      () => api.elections.get('abc'),
      () => api.elections.get(`${ID_A}00`),
      () => api.elections.ballot(ID_A, 'zz'.repeat(32)),
      () => api.elections.batch(ID_A, -1),
      () => api.search('hello'),
      () => api.search(`${ID_A}/${ID_B}/${ID_A}`),
    ];
    for (const call of bad) {
      await expect(Promise.resolve().then(call)).rejects.toBeInstanceOf(WardensInputError);
    }
    expect(urls).toEqual([]);
  });

  it('turns an error body into a typed WardensApiError', async () => {
    const { fetchImpl } = fakeFetch(() => ({
      status: 404,
      body: { error: 'election not found', code: 4040 },
    }));
    const err = await sdkWith(fetchImpl)
      .api.elections.get(ID_A)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WardensApiError);
    expect(err).toMatchObject({
      message: 'election not found',
      code: ExplorerErrorCode.ElectionNotFound,
      status: 404,
      notFound: true,
      busy: false,
      retryAfter: undefined,
    });
  });

  it('retries a busy answer after Retry-After, then gives up with retryAfter set', async () => {
    let calls = 0;
    const busy = {
      status: 503,
      body: { error: 'busy', code: 5030 },
      headers: { 'Retry-After': '0' },
    };
    const { fetchImpl } = fakeFetch(() =>
      ++calls < 3 ? busy : { body: { hubSchemaVersion: 16 } }
    );
    await expect(sdkWith(fetchImpl).api.info()).resolves.toMatchObject({ hubSchemaVersion: 16 });
    expect(calls).toBe(3);

    calls = 0;
    const always = fakeFetch(() => {
      calls++;
      return { ...busy, headers: { 'Retry-After': '0' } };
    });
    const err = await sdkWith(always.fetchImpl, { busyRetries: 1 })
      .api.info()
      .catch((e: unknown) => e);
    expect(err).toMatchObject({ code: 5030, status: 503, busy: true, retryAfter: 0 });
    expect(calls).toBe(2);
  });

  it('reports a failed fetch as unreachable-or-CORS', async () => {
    const fetchImpl = (() => Promise.reject(new TypeError('Failed to fetch'))) as typeof fetch;
    const err = await sdkWith(fetchImpl)
      .api.info()
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(WardensNetworkError);
    expect(err).toMatchObject({
      kind: 'unreachable',
      message: 'unreachable, or not a hub that serves the explorer (CORS)',
    });
  });

  it('reports an answer that is not the API as notAHub', async () => {
    const html = fakeFetch(() => ({ text: '<html>nginx</html>' }));
    await expect(sdkWith(html.fetchImpl).api.info()).rejects.toMatchObject({ kind: 'notAHub' });
    const other = fakeFetch(() => ({ status: 404, body: { message: 'nope' } }));
    await expect(sdkWith(other.fetchImpl).api.info()).rejects.toMatchObject({ kind: 'notAHub' });
  });

  it('times out and honours an abort signal', async () => {
    const hang = ((_: unknown, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      })) as typeof fetch;
    await expect(sdkWith(hang, { timeoutMs: 10 }).api.info()).rejects.toMatchObject({
      kind: 'timeout',
    });
    const controller = new AbortController();
    const pending = sdkWith(hang).api.info({ signal: controller.signal });
    controller.abort();
    await expect(pending).rejects.toMatchObject({ kind: 'aborted' });
  });

  it('keeps u64 values as exact strings and rejects JSON numbers', async () => {
    const big = '76861433640456465';
    const ok = fakeFetch(() => ({
      text: `{"state":"finished","tally":["${big}","0"],"partials":[{"index":0,"sums":["${big}","1"],"countedSetDigest":"aa"}]}`,
    }));
    const result = await sdkWith(ok.fetchImpl).api.elections.result(ID_A);
    expect(result.tally).toEqual([big, '0']);
    expect(result.partials[0].sums[0]).toBe(big);

    // 76861433640456465 is not representable as a double: as a number it would silently change.
    expect(String(JSON.parse(big))).not.toBe(big);
    const lossy = fakeFetch(() => ({
      text: `{"state":"finished","tally":[${big}],"partials":[]}`,
    }));
    await expect(sdkWith(lossy.fetchImpl).api.elections.result(ID_A)).rejects.toBeInstanceOf(
      WardensResponseError
    );
    const padded = fakeFetch(() => ({ body: { elections: [summary({ maxValue: '007' })] } }));
    await expect(sdkWith(padded.fetchImpl).api.elections.list()).rejects.toBeInstanceOf(
      WardensResponseError
    );
  });

  it('normalises search queries', () => {
    expect(parseSearchQuery(` 0x${ID_A.toUpperCase()} `)).toBe(ID_A);
    expect(parseSearchQuery(`${ID_A}/${ID_B}`)).toBe(`${ID_A}/${ID_B}`);
    expect(parseSearchQuery('')).toBeNull();
    expect(parseSearchQuery(ID_A.slice(2))).toBeNull();
  });

  it('refuses hub URLs that are not plain http(s) origins', () => {
    for (const hubUrl of [
      '',
      'hub.test',
      'ftp://hub.test',
      'http://u:p@hub.test',
      'http://hub.test/?x=1',
    ]) {
      expect(() => new WardensSDK({ hubUrl })).toThrow(WardensInputError);
    }
    expect(new WardensSDK({ hubUrl: ' https://hub.test/base/ ' }).hubUrl).toBe(
      'https://hub.test/base'
    );
  });
});
