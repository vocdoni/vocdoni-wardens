/** A `fetch` that answers from a table of path prefixes and records the URLs it was asked for. */
export interface FakeAnswer {
  status?: number;
  body?: unknown;
  text?: string;
  /** A postcard body, sent as `application/octet-stream`. */
  bytes?: Uint8Array;
  headers?: Record<string, string>;
}

export const fakeFetch = (answer: (url: URL) => FakeAnswer | Promise<FakeAnswer> | never) => {
  const urls: string[] = [];
  const fetchImpl = (async (input: RequestInfo | URL) => {
    const url = new URL(String(input));
    urls.push(url.toString());
    const a = await answer(url);
    const type = a.bytes ? 'application/octet-stream' : 'application/json';
    return new Response(
      (a.bytes as BodyInit | undefined) ?? a.text ?? JSON.stringify(a.body ?? {}),
      {
        status: a.status ?? 200,
        headers: { 'content-type': type, ...a.headers },
      }
    );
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
  organizerPk: 'ab',
  batchCount: 1,
  ballotCount: 3,
  voterCount: 3,
  ...over,
});

/** `GET /explorer/v1/info` of a hub on this build's protocol versions. */
export const info = (over: Record<string, unknown> = {}) => ({
  protocolVersion: 12,
  envelopeVersion: 2,
  hubSchemaVersion: 22,
  wardens: 3,
  wardensConnected: 3,
  elections: { keyCeremony: 1, ready: 2, closing: 0, tallying: 0, finished: 4, failed: 1 },
  ...over,
});

/** A logger that keeps every line, to check what is and is not written. */
export const recordingLogger = () => {
  const lines: { level: string; message: string; fields?: Record<string, unknown> }[] = [];
  const at = (level: string) => (message: string, fields?: Record<string, unknown>) =>
    lines.push({ level, message, fields });
  return {
    logger: { debug: at('debug'), info: at('info'), warn: at('warn'), error: at('error') },
    lines,
    text: () => JSON.stringify(lines),
  };
};
