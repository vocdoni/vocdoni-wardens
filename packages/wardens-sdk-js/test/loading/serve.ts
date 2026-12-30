import { readFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { extname, join, normalize } from 'node:path';

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.mjs': 'text/javascript',
  '.css': 'text/css',
  '.json': 'application/json',
  '.wasm': 'application/wasm',
  '.map': 'application/json',
};

/** A handler that answers returns true; otherwise the request falls through. */
export type Route = (req: IncomingMessage, res: ServerResponse) => boolean | Promise<boolean>;

export interface Served {
  port: number;
  close: () => Promise<void>;
}

export interface ServeOptions {
  /** Added to every response, such as a content security policy. */
  headers?: Record<string, string>;
  /** Tried before the files. */
  route?: Route;
  /** Default: any free port. */
  port?: number;
}

/** A static server of `root` on 127.0.0.1; the `.wasm` is served as `application/wasm`. */
export const serve = async (root: string | null, options: ServeOptions = {}): Promise<Served> => {
  const server = createServer((req, res) => {
    void (async () => {
      for (const [name, value] of Object.entries(options.headers ?? {})) res.setHeader(name, value);
      if (await options.route?.(req, res)) return;
      const path = decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname);
      const file = normalize(
        join(root ?? '/nonexistent', path.endsWith('/') ? `${path}index.html` : path)
      );
      if (root === null || !file.startsWith(root)) {
        res.writeHead(404).end();
        return;
      }
      try {
        const body = await readFile(file);
        res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' });
        res.end(body);
      } catch {
        res.writeHead(404).end();
      }
    })();
  });
  await new Promise<void>(resolve => server.listen(options.port ?? 0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
};
