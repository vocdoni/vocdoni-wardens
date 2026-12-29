// The Node worker entry (dist/worker.node.mjs): the RPC server over the bundled glue.
import { parentPort } from 'node:worker_threads';
import * as glue from '#wasm-glue';
import type { ToInstance } from './protocol';
import { createServer } from './serve';

const port = parentPort;
if (port) {
  const server = createServer(glue);
  port.on('message', (data: ToInstance) =>
    server.handle(data, (message, transfer) => port.postMessage(message, transfer ?? []))
  );
}
