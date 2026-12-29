import { createServer, request, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { hexToBytes } from './bytes';

/** Rewrites the body of one GET response, or returns null to pass it through untouched. */
export type Tamper = (path: string, body: Uint8Array) => Uint8Array | null;

export interface TamperProxy {
  url: string;
  /** `METHOD path` of every request, in order. */
  requests: string[];
  /** Paths whose response was rewritten. */
  tampered: string[];
  /** Tamper functions that threw (the request then failed with 502): unexpected bytes. */
  errors: string[];
  close(): Promise<void>;
}

const readAll = async (stream: IncomingMessage) => {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks);
};

/** An HTTP proxy in front of `upstream` on 127.0.0.1; `tamper` sees every GET response body. */
export const startTamperProxy = async (upstream: string, tamper: Tamper): Promise<TamperProxy> => {
  const target = new URL(upstream);
  const requests: string[] = [];
  const tampered: string[] = [];
  const errors: string[] = [];

  const handle = async (req: IncomingMessage, res: ServerResponse) => {
    const path = req.url ?? '/';
    requests.push(`${req.method} ${path}`);
    const body = await readAll(req);
    const headers = { ...req.headers, host: target.host };
    const upstreamRes = await new Promise<IncomingMessage>((resolve, reject) => {
      const out = request(
        { host: target.hostname, port: target.port, method: req.method, path, headers },
        resolve
      );
      out.on('error', reject);
      out.end(body);
    });
    let payload: Uint8Array = await readAll(upstreamRes);
    if (req.method === 'GET' && upstreamRes.statusCode === 200) {
      const pathname = new URL(path, 'http://proxy').pathname;
      try {
        const changed = tamper(pathname, payload);
        if (changed) {
          payload = changed;
          tampered.push(pathname);
        }
      } catch (err) {
        // Never pass bytes through that the tamper could not change: the check would then run on
        // honest data and prove nothing.
        errors.push(`${pathname}: ${(err as Error).message}`);
        res.writeHead(502).end();
        return;
      }
    }
    const outHeaders = { ...upstreamRes.headers, 'content-length': String(payload.length) };
    delete outHeaders['transfer-encoding'];
    res.writeHead(upstreamRes.statusCode ?? 502, outHeaders);
    res.end(payload);
  };

  const server = createServer((req, res) => {
    handle(req, res).catch((err: Error) => {
      errors.push(`proxy: ${err.message}`);
      res.destroy();
    });
  });
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    requests,
    tampered,
    errors,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
  };
};

/** A postcard varint: its value and its length in bytes. */
const readVarint = (bytes: Uint8Array, at: number) => {
  let value = 0n;
  for (let i = 0; i < 10; i++) {
    const b = bytes[at + i];
    if (b === undefined) throw new Error('truncated varint');
    value |= BigInt(b & 0x7f) << BigInt(7 * i);
    if ((b & 0x80) === 0) return { value, length: i + 1 };
  }
  throw new Error('varint longer than 10 bytes');
};

const startsWithAt = (bytes: Uint8Array, at: number, prefix: Uint8Array) =>
  prefix.every((b, i) => bytes[at + i] === b);

/**
 * Flips the lowest bit of the first tally value of `GET /v1/elections/{id}/result` (postcard: state
 * 4, `Some`, the election id, the tally length, the varints); a varint's first byte keeps its
 * length, so the body still decodes and only the tally check can catch it.
 */
export const flipFirstTallyValue =
  (electionId: string, publishedTally: readonly string[]): Tamper =>
  (path, body) => {
    if (path !== `/v1/elections/${electionId}/result`) return null;
    const id = hexToBytes(electionId);
    if (body[0] !== 4 || body[1] !== 1 || !startsWithAt(body, 2, id)) {
      throw new Error('result body is not a finished result of this election');
    }
    const count = readVarint(body, 34);
    let at = 34 + count.length;
    const values: string[] = [];
    for (let i = 0n; i < count.value; i++) {
      const v = readVarint(body, at);
      values.push(String(v.value));
      at += v.length;
    }
    if (values.join(',') !== publishedTally.join(',')) {
      throw new Error(`parsed tally ${values.join(',')} is not the published one`);
    }
    const out = Uint8Array.from(body);
    out[34 + count.length] ^= 0x01;
    return out;
  };

/**
 * Flips the last byte of `organizer_sig` in `GET /v1/elections/{id}`. In `ElectionInfo` the params
 * end with the committee (count, then the warden ids) and the signature's length and bytes follow,
 * so the body keeps its length and still decodes while the signature no longer verifies.
 */
export const flipOrganizerSig =
  (electionId: string, committee: readonly string[]): Tamper =>
  (path, body) => {
    if (path !== `/v1/elections/${electionId}`) return null;
    const ids = hexToBytes(committee.join(''));
    const at = Buffer.from(body).indexOf(ids);
    if (at < 1 || body[at - 1] !== committee.length) throw new Error('no committee in the params');
    const sig = readVarint(body, at + ids.length);
    // ML-DSA-65 signatures are 3,309 bytes.
    if (sig.value !== 3309n) throw new Error(`organizer_sig of ${sig.value} bytes`);
    const out = Uint8Array.from(body);
    out[at + ids.length + sig.length + 3309 - 1] ^= 0x01;
    return out;
  };
