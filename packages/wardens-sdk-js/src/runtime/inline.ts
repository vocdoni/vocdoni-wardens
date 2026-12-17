// The in-process instance of inline mode (dist/inline.mjs): the RPC server over the glue.
import * as glue from '#wasm-glue';
import { createServer, type Server } from './serve';

/** A server over the glue; every inline runtime of a process shares the glue's one instance. */
export const createInlineServer = (): Server => createServer(glue);
