declare const __WARDENS_WASM_SHA256__: string | undefined;

/**
 * The sha256 of the production `.wasm`, compiled in from wasm/manifest.json by the build. A
 * build without one loads no WASM; there is no option to skip or replace this check.
 */
export const WASM_SHA256: string | null =
  typeof __WARDENS_WASM_SHA256__ === 'string' ? __WARDENS_WASM_SHA256__ : null;
