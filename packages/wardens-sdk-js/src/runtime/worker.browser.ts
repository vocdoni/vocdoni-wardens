// The browser worker entry (dist/worker.browser.mjs): the RPC server over the bundled glue.
import * as glue from '#wasm-glue';
import type { ToInstance } from './protocol';
import { createServer } from './serve';

interface Scope {
  postMessage(message: unknown, transfer?: ArrayBuffer[]): void;
  onmessage: ((event: { data: ToInstance }) => void) | null;
}

const scope = globalThis as unknown as Scope;
const server = createServer(glue);
scope.onmessage = ({ data }) =>
  server.handle(data, (message, transfer) => scope.postMessage(message, transfer ?? []));
