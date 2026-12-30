import type { Server } from './serve';
import type { Role, WorkerLike } from './types';

/** The module of inline mode (src/runtime/inline.ts, dist/inline.mjs). */
export interface InlineModule {
  createInlineServer(): Server;
}

/** What differs between a browser and Node: `#platform` picks one by export condition. */
export interface Platform {
  /** A browser tab, where the size limit of a whole-election check applies (verifier/limits). */
  readonly browser: boolean;
  /** The `.wasm` bytes from `source`, or from the file shipped next to the SDK. */
  readWasm(source?: string | URL): Promise<Uint8Array>;
  /** A worker running the SDK's worker entry. */
  spawnWorker(role: Role): WorkerLike;
  loadInline(): Promise<InlineModule>;
}
