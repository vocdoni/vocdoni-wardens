/** A `fetch` that answers from a table of path prefixes and records the URLs it was asked for. */
export interface FakeAnswer {
  status?: number;
  body?: unknown;
  text?: string;
  headers?: Record<string, string>;
}

export const fakeFetch = (answer: (url: URL) => FakeAnswer | Promise<FakeAnswer> | never) => {
  const urls: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input));
    urls.push(url.toString());
    const a = await answer(url);
    return new Response(a.text ?? JSON.stringify(a.body ?? {}), {
      status: a.status ?? 200,
      headers: { 'content-type': 'application/json', ...a.headers },
    });
  }) as typeof fetch;
  return { fetchImpl, urls };
};

export const ID_A = 'a'.repeat(64);
export const ID_B = 'b'.repeat(64);

export const pagination = (totalItems = 0) => ({
  totalItems,
  previousPage: null,
  currentPage: 0,
  nextPage: null,
  lastPage: 0,
});

export const summary = (over: Record<string, unknown> = {}) => ({
  electionId: ID_A,
  state: 'finished',
  start: '2026-12-16T10:00:00Z',
  end: '2026-12-16T11:00:00Z',
  nu: 3,
  theta: 2,
  quorumQ: 2,
  numFields: 2,
  maxValue: '76861433640456465',
  eligibility: 'census',
  verified: false,
  organizerPk: 'ab',
  batchCount: 1,
  ballotCount: 3,
  voterCount: 3,
  ...over,
});
