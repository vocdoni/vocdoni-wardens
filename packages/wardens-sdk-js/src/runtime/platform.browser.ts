import { WasmError } from '../errors';
import { browserAssets } from './browserAssets';
import type { Platform } from './platform';

/** Browsers: the `.wasm` by `fetch`, module Web Workers. */
export const platform: Platform = {
  browser: true,
  async readWasm(source) {
    const response = await fetch(source ?? browserAssets.wasm());
    if (!response.ok) throw new WasmError('load', `fetching the wasm gave HTTP ${response.status}`);
    return new Uint8Array(await response.arrayBuffer());
  },
  spawnWorker: () => browserAssets.worker(),
  loadInline: () => browserAssets.inline(),
};
