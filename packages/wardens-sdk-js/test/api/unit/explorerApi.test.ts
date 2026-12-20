import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  ConfigError,
  ExplorerApi,
  ExplorerApiError,
  ExplorerErrorCode,
  HubDecodeError,
  HubHttpError,
  HubNetworkError,
  HubResponseTooLargeError,
  InvalidInputError,
  MAX_EXPLORER_BODY_BYTES,
  WardensSDK,
  parseSearchQuery,
  stateCount,
  type MetadataDocument,
} from '../../../src';
import { bytesToHex, hexToBytes } from '../../../src/utils/hex';
import {
  fakeFetch,
  ID_A,
  ID_B,
  info,
  pagination,
  recordingLogger,
  summary,
} from '../../helpers/fakeHub';
import { apiError, realRuntime } from '../../helpers/organizerHub';
import { REAL } from '../../helpers/runtimeEnv';

const HUB = 'http://hub.test:8700';
const sdkWith = (fetchImpl: typeof fetch, extra = {}) =>
  new WardensSDK({ hubUrl: `${HUB}/`, fetch: fetchImpl, ...extra });

/** An API whose busy waits are recorded instead of slept. */
const apiWith = (fetchImpl: typeof fetch, extra = {}) => {
  const sleeps: number[] = [];
  const api = new ExplorerApi({
    hubUrl: HUB,
    fetch: fetchImpl,
    sleep: ms => {
      sleeps.push(ms);
      return Promise.resolve();
    },
    ...extra,
  });
  return { api, sleeps };
};

const BUSY = { status: 503, body: { error: 'busy', code: 5030 } };

describe('explorer API client', () => {
  it('builds every route under /explorer/v1 with page and limit', async () => {
    const { fetchImpl, urls } = fakeFetch(url =>
      url.pathname.endsWith('/result')
        ? { body: { tally: null, partials: [] } }
        : url.pathname.endsWith('/info')
          ? { body: info() }
          : {
              body: {
                ...Object.fromEntries(
                  [
                    'elections',
                    'batches',
                    'ballots',
                    'exclusions',
                    'complaints',
                    'wardens',
                    'hits',
                  ].map(key => [key, []])
                ),
                signerIndices: [],
                ...summary(),
                params: { maxValue: '1' },
                pagination: pagination(),
              },
            }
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
      () => api.elections.list({ page: 2 ** 32 }),
      () => api.elections.list({ limit: 0 }),
      () => api.elections.list({ limit: 101 }),
      () => api.elections.list({ state: 'open' as never }),
      () => api.elections.get('abc'),
      () => api.elections.get(`${ID_A}00`),
      () => api.elections.ballot(ID_A, 'zz'.repeat(32)),
      () => api.elections.batch(ID_A, -1),
      () => api.elections.batch(ID_A, Number.NaN),
      () => api.search('hello'),
      () => api.search(`${ID_A}/${ID_B}/${ID_A}`),
    ];
    for (const call of bad) {
      await expect(Promise.resolve().then(call)).rejects.toBeInstanceOf(InvalidInputError);
    }
    expect(urls).toEqual([]);
  });

  it('turns an error body into a typed ExplorerApiError', async () => {
    const { fetchImpl } = fakeFetch(() => ({
      status: 404,
      body: { error: 'election not found', code: 4040 },
    }));
    const err = await sdkWith(fetchImpl)
      .api.elections.get(ID_A)
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ExplorerApiError);
    expect(err).toMatchObject({
      code: 'EXPLORER_API',
      apiCode: ExplorerErrorCode.ElectionNotFound,
      status: 404,
      detail: 'election not found',
      notFound: true,
      busy: false,
      retryable: false,
      retryAfter: undefined,
    });
    // Hub text stays on the error object, out of the SDK's own message.
    expect((err as Error).message).not.toContain('election not found');
  });

  it('retries a busy answer after Retry-After, at most 8 tries and 60 s of waits', async () => {
    let calls = 0;
    const later = fakeFetch(() =>
      ++calls < 3 ? { ...BUSY, headers: { 'Retry-After': '2' } } : { body: info() }
    );
    const first = apiWith(later.fetchImpl);
    await expect(first.api.info()).resolves.toMatchObject({ hubSchemaVersion: 22 });
    expect(calls).toBe(3);
    expect(first.sleeps).toEqual([2000, 2000]);

    // Without a header the wait is 1 s; the eighth busy answer is thrown.
    const always = fakeFetch(() => BUSY);
    const second = apiWith(always.fetchImpl);
    const err = await second.api.info().catch((e: unknown) => e);
    expect(err).toMatchObject({ apiCode: 5030, status: 503, busy: true, retryable: true });
    expect(always.urls).toHaveLength(8);
    expect(second.sleeps).toEqual(Array(7).fill(1000));

    // 25 s hints: two waits fit in 60 s, a third would not.
    const slow = fakeFetch(() => ({ ...BUSY, headers: { 'Retry-After': '25' } }));
    const third = apiWith(slow.fetchImpl);
    await expect(third.api.info()).rejects.toMatchObject({ retryAfter: 25 });
    expect(slow.urls).toHaveLength(3);
    expect(third.sleeps).toEqual([25_000, 25_000]);

    // Only 5030 is retried: a query over the work budget (5031) would fail on every try.
    const internal = fakeFetch(() => ({ status: 500, body: { error: 'x', code: 5000 } }));
    await expect(apiWith(internal.fetchImpl).api.info()).rejects.toMatchObject({ apiCode: 5000 });
    expect(internal.urls).toHaveLength(1);
    const over = fakeFetch(() => ({ status: 503, body: { error: 'over budget', code: 5031 } }));
    await expect(apiWith(over.fetchImpl).api.info()).rejects.toMatchObject({
      apiCode: ExplorerErrorCode.OverBudget,
      busy: false,
      retryable: false,
    });
    expect(over.urls).toHaveLength(1);
  });

  it('refuses an answer over 1 MiB, declared or streamed', async () => {
    const declared = fakeFetch(() => ({
      text: '{}',
      headers: { 'content-length': String(MAX_EXPLORER_BODY_BYTES + 1) },
    }));
    await expect(apiWith(declared.fetchImpl).api.info()).rejects.toBeInstanceOf(
      HubResponseTooLargeError
    );
    // A chunked body without Content-Length is cut while it streams.
    const streamed = (() => {
      let sent = 0;
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          sent += 64 * 1024;
          controller.enqueue(new Uint8Array(64 * 1024));
          if (sent > 4 * MAX_EXPLORER_BODY_BYTES) controller.close();
        },
      });
      return Promise.resolve(new Response(body, { status: 200 }));
    }) as typeof fetch;
    await expect(apiWith(streamed).api.info()).rejects.toMatchObject({
      code: 'HUB_RESPONSE_TOO_LARGE',
      limit: MAX_EXPLORER_BODY_BYTES,
    });
    const exact = fakeFetch(() => ({ body: { pad: 'y'.repeat(MAX_EXPLORER_BODY_BYTES - 20) } }));
    await expect(apiWith(exact.fetchImpl).api.openapi()).resolves.toHaveProperty('pad');
  });

  it('reports a failed fetch as a retryable network error', async () => {
    const fetchImpl = (() => Promise.reject(new TypeError('Failed to fetch'))) as typeof fetch;
    const err = await sdkWith(fetchImpl)
      .api.info()
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HubNetworkError);
    expect(err).toMatchObject({ timedOut: false, retryable: true, route: '/explorer/v1/info' });
  });

  it('reports an answer that is not the API as an HTTP or decode error', async () => {
    const html = fakeFetch(() => ({ text: '<html>nginx</html>' }));
    await expect(sdkWith(html.fetchImpl).api.info()).rejects.toBeInstanceOf(HubDecodeError);
    const proxy = fakeFetch(() => ({ status: 502, text: 'bad gateway' }));
    await expect(sdkWith(proxy.fetchImpl).api.info()).rejects.toMatchObject({
      status: 502,
      body: 'bad gateway',
      retryable: true,
    });
    const other = fakeFetch(() => ({ status: 404, body: { message: 'nope' } }));
    await expect(sdkWith(other.fetchImpl).api.info()).rejects.toBeInstanceOf(HubHttpError);
    const list = fakeFetch(() => ({ body: [1, 2] }));
    await expect(sdkWith(list.fetchImpl).api.info()).rejects.toBeInstanceOf(HubDecodeError);
  });

  it('refuses a JSON object of another shape on the routes the explorer renders', async () => {
    const { api } = sdkWith(fakeFetch(() => ({ body: { error: 'not this route' } })).fetchImpl);
    const calls: (() => Promise<unknown>)[] = [
      () => api.info(),
      () => api.elections.list(),
      () => api.elections.batches(ID_A),
      () => api.elections.batch(ID_A, 0),
      () => api.elections.batchBallots(ID_A, 0),
      () => api.elections.exclusions(ID_A),
      () => api.elections.complaints(ID_A),
      () => api.wardens.list(),
    ];
    for (const call of calls) await expect(call()).rejects.toBeInstanceOf(HubDecodeError);
    // A list with no pagination is not a page either.
    const bare = fakeFetch(() => ({ body: { wardens: [] } }));
    await expect(sdkWith(bare.fetchImpl).api.wardens.list()).rejects.toMatchObject({
      name: 'HubDecodeError',
      route: '/explorer/v1/wardens',
    });
  });

  it('times out, and an abort rejects with the signal reason', async () => {
    const hang = ((_: unknown, init?: RequestInit) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      })) as typeof fetch;
    const timed = new ExplorerApi({ hubUrl: HUB, fetch: hang, timeoutMs: 10 });
    await expect(timed.info()).rejects.toMatchObject({ code: 'HUB_NETWORK', timedOut: true });

    const controller = new AbortController();
    const pending = sdkWith(hang).api.info({ signal: controller.signal });
    const reason = new Error('stop');
    controller.abort(reason);
    await expect(pending).rejects.toBe(reason);

    // An abort during a busy wait ends the wait.
    const busy = fakeFetch(() => BUSY);
    const waiting = new AbortController();
    const api = new ExplorerApi({ hubUrl: HUB, fetch: busy.fetchImpl });
    const run = api.info({ signal: waiting.signal });
    await new Promise(resolve => setTimeout(resolve, 10));
    waiting.abort();
    await expect(run).rejects.toMatchObject({ name: 'AbortError' });
    expect(busy.urls).toHaveLength(1);
  });

  it('keeps u64 values as exact strings and rejects JSON numbers', async () => {
    const big = '76861433640456465';
    const ok = fakeFetch(() => ({
      text: `{"state":"finished","tally":["${big}","0"],"partials":[{"index":1,"sums":["${big}","1"],"countedSetDigest":"aa"}]}`,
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
      HubDecodeError
    );
    const padded = fakeFetch(() => ({ body: { elections: [summary({ maxValue: '007' })] } }));
    await expect(sdkWith(padded.fetchImpl).api.elections.list()).rejects.toBeInstanceOf(
      HubDecodeError
    );
    const weight = fakeFetch(() => ({ body: { status: 'logged', weight: 1 } }));
    await expect(sdkWith(weight.fetchImpl).api.elections.ballot(ID_A, ID_B)).rejects.toBeInstanceOf(
      HubDecodeError
    );
  });

  it('returns the served shapes: ballot union, exclusions, search hits', async () => {
    const answers: Record<string, unknown> = {
      [`/explorer/v1/elections/${ID_A}/ballots/${ID_B}`]: { status: 'quarantined' },
      [`/explorer/v1/elections/${ID_A}/exclusions`]: {
        exclusions: [{ pkgDigest: ID_B }],
        pagination: pagination(1),
      },
      '/explorer/v1/search': { hits: [{ type: 'election', electionId: ID_A }] },
    };
    const { fetchImpl } = fakeFetch(url => ({ body: answers[url.pathname] }));
    const { api } = sdkWith(fetchImpl);
    const ballot = await api.elections.ballot(ID_A, ID_B);
    expect(ballot).toEqual({ status: 'quarantined' });
    expect((await api.elections.exclusions(ID_A)).exclusions).toEqual([{ pkgDigest: ID_B }]);
    expect(await api.search(ID_A)).toEqual([{ type: 'election', electionId: ID_A }]);
  });

  it('counts elections per state, key_ceremony under keyCeremony', () => {
    const hub = info();
    expect(stateCount(hub, 'key_ceremony')).toBe(1);
    expect(stateCount(hub, 'ready')).toBe(2);
    expect(stateCount(hub, 'failed')).toBe(1);
  });

  it('logs routes and sizes, never the hub text', async () => {
    const canary = 'CANARY-hub-detail-7f3a';
    const { logger, text } = recordingLogger();
    const { fetchImpl } = fakeFetch(() => ({ ...BUSY, body: { error: canary, code: 5030 } }));
    const api = new ExplorerApi({
      hubUrl: HUB,
      fetch: fetchImpl,
      logger,
      sleep: () => Promise.resolve(),
    });
    const err = await api.info().catch((e: unknown) => e);
    expect(err).toMatchObject({ detail: canary });
    expect((err as Error).message).not.toContain(canary);
    expect(text()).toContain('/explorer/v1/info');
    expect(text()).not.toContain(canary);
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
      expect(() => new WardensSDK({ hubUrl })).toThrow(ConfigError);
      expect(() => new ExplorerApi({ hubUrl })).toThrow(ConfigError);
    }
    expect(new WardensSDK({ hubUrl: ' https://hub.test/base/ ' }).settings.hubUrl).toBe(
      'https://hub.test/base'
    );
  });
});

const metadataVectors = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../fixtures/metadata-vectors.json', import.meta.url)),
    'utf8'
  )
) as { metadata: { docHex: string; paramsHex: string; policyHex: string; electionId: string }[] };

// A hub that serves `doc` as the description of every election, with `paramsHex` as its params
// and `policy` as its ballot policy (none: the hub's postcard NotFound).
const describingHub = (doc: Uint8Array | null, paramsHex = 'ab', policy?: Uint8Array) =>
  fakeFetch(url =>
    url.pathname.endsWith('/metadata')
      ? doc === null
        ? { status: 404, body: { error: 'no description', code: 4046 } }
        : { text: new TextDecoder().decode(doc) }
      : url.pathname.endsWith('/policy')
        ? policy
          ? { bytes: policy }
          : { status: 404, bytes: apiError('NotFound') }
        : { body: { maxValue: '3', params: { maxValue: '3' }, paramsHex } }
  );

describe('election descriptions', () => {
  const doc = new TextEncoder().encode('{"v":1,"title":"Board"}');

  it('a bare client hands over the exact bytes, unchecked, and refuses to check them itself', async () => {
    const { fetchImpl, urls } = describingHub(doc);
    const { api } = apiWith(fetchImpl);
    expect(await api.elections.metadataBytes(ID_A)).toEqual(doc);
    expect(urls).toEqual([`${HUB}/explorer/v1/elections/${ID_A}/metadata`]);
    await expect(api.elections.metadata(ID_A)).rejects.toBeInstanceOf(ConfigError);
    expect(urls).toHaveLength(1);
    const none = apiWith(describingHub(null).fetchImpl).api;
    expect(await none.elections.metadataBytes(ID_A)).toBeNull();
  });

  it('checks the bytes against the params served for the election before returning them', async () => {
    const opened = { bytes: doc } as MetadataDocument;
    const openMetadata = vi.fn(() => Promise.resolve(opened));
    const { api } = apiWith(describingHub(doc, 'cafe').fetchImpl, { openMetadata });
    expect(await api.elections.metadata(`0x${ID_A.toUpperCase()}`)).toBe(opened);
    expect(openMetadata).toHaveBeenCalledWith(doc, 'cafe', ID_A, undefined);
    const none = apiWith(describingHub(null).fetchImpl, { openMetadata }).api;
    expect(await none.elections.metadata(ID_A)).toBeNull();
    expect(openMetadata).toHaveBeenCalledTimes(1);
  });

  it.skipIf(!REAL)(
    "sdk.api opens a description in WASM under the served policy and refuses one that is not the election's",
    async () => {
      const runtime = realRuntime();
      try {
        const [first, second] = metadataVectors.metadata;
        const { docHex, paramsHex, electionId } = first;
        const bytes = hexToBytes(docHex);
        const policy = hexToBytes(first.policyHex);
        const sdk = sdkWith(describingHub(bytes, paramsHex, policy).fetchImpl, { runtime });
        const opened = await sdk.api.elections.metadata(electionId);
        expect(bytesToHex(opened?.bytes ?? new Uint8Array())).toBe(docHex);
        expect(opened?.policy).toEqual(policy);
        const edited = new TextEncoder().encode(
          new TextDecoder().decode(bytes).replace('"salt":"4', '"salt":"5')
        );
        // A changed document, a policy of other params and no policy at all are all mismatches.
        for (const [stored, served] of [
          [edited, policy],
          [bytes, hexToBytes(second.policyHex)],
          [bytes, undefined],
        ] as const) {
          const other = sdkWith(describingHub(stored, paramsHex, served).fetchImpl, { runtime });
          await expect(other.api.elections.metadata(electionId)).rejects.toMatchObject({
            name: 'VerificationError',
            reason: 'metadata_mismatch',
          });
        }
      } finally {
        await runtime.destroy();
      }
    }
  );
});
