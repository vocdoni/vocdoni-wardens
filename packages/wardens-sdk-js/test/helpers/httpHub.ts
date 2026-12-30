import { createServer, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { hexToBytes } from '../../src/utils/hex';
import { info, summary } from './fakeHub';
import { wardensResponse } from './organizerHub';
import { VERIFIED, apiError, electionPath, packageStatus } from './verifiedFixture';

export interface HttpRequest {
  method: string;
  path: string;
  /** The query string with its `?`, or empty. */
  search: string;
}

/** Bytes are served as postcard, anything else as JSON. */
export interface HttpAnswer {
  status?: number;
  body: unknown;
}

export type HttpHandler = (req: HttpRequest) => HttpAnswer | undefined;

const drain = (req: IncomingMessage) =>
  new Promise<void>(resolve => {
    req.on('data', () => undefined);
    req.on('end', resolve);
  });

/**
 * A real HTTP hub on 127.0.0.1: the wasm verifier fetches from its own worker, so a `fetch`
 * double cannot reach it. Unanswered requests get a postcard `NotFound`.
 */
export const httpHub = async (handler: HttpHandler) => {
  const requests: HttpRequest[] = [];
  const server = createServer((req, res) => {
    void drain(req).then(() => {
      const url = new URL(req.url ?? '/', 'http://x');
      const r = { method: req.method ?? 'GET', path: url.pathname, search: url.search };
      requests.push(r);
      const answer = handler(r) ?? { status: 404, body: apiError('NotFound') };
      const bytes = answer.body instanceof Uint8Array;
      const body = bytes ? (answer.body as Uint8Array) : JSON.stringify(answer.body);
      res.writeHead(answer.status ?? 200, {
        'content-type': bytes ? 'application/octet-stream' : 'application/json',
      });
      res.end(body);
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
};

/** The recorded verified election's `/v1` routes; `counted` is batch 1, position 0. */
export const COUNTED_AT = { batchNo: 1, position: 0 };
export const SUPERSEDED_AT = { batchNo: 0, position: 0 };

const TRUSTED_KEYS = VERIFIED.trusted
  .trim()
  .split('\n')
  .map(line => line.split(' ')[0]);

/**
 * The recorded verified election as a hub serves it: its `/v1` routes, the explorer's info and
 * election summary, `/v1/wardens` listing the trusted wardens, and the two receipts' fates.
 * POSTs are refused with `BadRequest`.
 */
export const verifiedHandler: HttpHandler = ({ method, path, search }) => {
  if (method !== 'GET') return { status: 400, body: apiError('BadRequest') };
  if (path === '/explorer/v1/info') return { body: info() };
  if (path === `/explorer/v1/elections/${VERIFIED.electionId}`) {
    return {
      body: summary({
        electionId: VERIFIED.electionId,
        batchCount: 2,
        params: { maxValue: '1' },
      }),
    };
  }
  if (path === '/v1/wardens') {
    const wardens = TRUSTED_KEYS.map((key, i) => ({
      pk: hexToBytes(key),
      name: `warden-${i + 1}`,
      connected: true,
    }));
    return { body: wardensResponse(wardens) };
  }
  const fates: Record<string, { batchNo: number; position: number }> = {
    [VERIFIED.counted]: COUNTED_AT,
    [VERIFIED.superseded]: SUPERSEDED_AT,
  };
  for (const [digest, at] of Object.entries(fates)) {
    if (path === `${electionPath}/packages/${digest}`) {
      return { body: packageStatus({ fate: 'logged', ...at }) };
    }
  }
  if (path.startsWith('/explorer/'))
    return { status: 404, body: { error: 'not found', code: 4041 } };
  // The recording keys a paged read, such as `/log?from=0&limit=2`, by its query.
  const bytes = VERIFIED.routes.get(path + search) ?? VERIFIED.routes.get(path);
  return bytes ? { body: bytes } : undefined;
};
