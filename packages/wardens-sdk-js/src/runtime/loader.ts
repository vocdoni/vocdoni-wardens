import { WasmError } from '../errors';
import type { Platform } from './platform';
import { messageOf } from './protocol';
import { sha256Digest } from './sha256';

/**
 * Reads the `.wasm`, checks its sha256 against `pin` and compiles it. The bytes are copied
 * first, so a caller's array changed after the check cannot reach the compiler.
 */
export const loadModule = async (
  source: string | URL | Uint8Array | undefined,
  platform: Platform,
  pin: string | null
): Promise<WebAssembly.Module> => {
  if (pin === null) {
    throw new WasmError('integrity', 'this build of the SDK pins no wasm sha256, so it loads none');
  }
  let bytes: Uint8Array;
  try {
    bytes = source instanceof Uint8Array ? source.slice() : await platform.readWasm(source);
  } catch (err) {
    if (err instanceof WasmError) throw err;
    throw new WasmError('load', `cannot read the wasm: ${messageOf(err)}`, { cause: err });
  }
  const digest = await sha256Digest(bytes);
  if (digest !== pin) {
    throw new WasmError('integrity', `the wasm's sha256 is ${digest}, not the pinned ${pin}`);
  }
  try {
    return await WebAssembly.compile(bytes as BufferSource);
  } catch (err) {
    throw new WasmError('load', `the wasm does not compile: ${messageOf(err)}`, { cause: err });
  }
};
