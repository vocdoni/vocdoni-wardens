import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { Worker } from 'node:worker_threads';
import { WasmError } from '../errors';
import type { InlineModule, Platform } from './platform';

// A drive letter (C:\...) is a path, not a URL scheme.
const urlOf = (source: string | URL): URL | null =>
  source instanceof URL
    ? source
    : /^[a-z][a-z0-9+.-]+:/i.test(source) && !/^[a-z]:[\\/]/i.test(source)
      ? new URL(source)
      : null;

/** Node: the `.wasm` from a file or over http(s), workers from `worker_threads`. */
export const platform: Platform = {
  browser: false,
  async readWasm(source) {
    const where = source ?? new URL('./wardens_sdk_wasm_bg.wasm', import.meta.url);
    const url = urlOf(where);
    if (url && (url.protocol === 'http:' || url.protocol === 'https:')) {
      const response = await fetch(url);
      if (!response.ok)
        throw new WasmError('load', `fetching the wasm gave HTTP ${response.status}`);
      return new Uint8Array(await response.arrayBuffer());
    }
    return new Uint8Array(await readFile(url ? fileURLToPath(url) : (where as string)));
  },
  spawnWorker: () => new Worker(new URL('./worker.node.mjs', import.meta.url)),
  // The build keeps this import external: dist/inline.mjs next to the bundle.
  loadInline: () => import('./inline') as Promise<InlineModule>,
};
