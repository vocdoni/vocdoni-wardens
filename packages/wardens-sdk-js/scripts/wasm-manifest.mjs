// wasm/manifest.json ({ file, sha256 }): the .wasm the build ships and the pin compiled into it.
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const WASM_DIR = fileURLToPath(new URL('../wasm/', import.meta.url));
const MANIFEST = `${WASM_DIR}manifest.json`;
const DEFAULT_FILE = 'wardens_sdk_wasm_bg.wasm';
const GLUE = 'wardens_sdk_wasm.js';

const sha256 = path => createHash('sha256').update(readFileSync(path)).digest('hex');

/**
 * The manifest with absolute paths, after checking the file against its sha256; `null` when
 * wasm/ has none. `provisional` writes one for a .wasm that wasm-bindgen left without it.
 */
export const readManifest = ({ provisional = false } = {}) => {
  if (!existsSync(MANIFEST)) {
    if (!provisional || !existsSync(`${WASM_DIR}${DEFAULT_FILE}`)) return null;
    const file = DEFAULT_FILE;
    writeFileSync(MANIFEST, `${JSON.stringify({ file, sha256: sha256(`${WASM_DIR}${file}`) }, null, 2)}\n`);
  }
  const { file, sha256: pinned } = JSON.parse(readFileSync(MANIFEST, 'utf8'));
  if (typeof file !== 'string' || !/^[\w.-]+\.wasm$/.test(file) || !/^[0-9a-f]{64}$/.test(pinned)) {
    throw new Error(`${MANIFEST}: expected { file, sha256 }`);
  }
  const wasm = `${WASM_DIR}${file}`;
  if (sha256(wasm) !== pinned) throw new Error(`${wasm} does not match the sha256 of ${MANIFEST}`);
  return { file, sha256: pinned, wasm, glue: `${WASM_DIR}${GLUE}` };
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const manifest = readManifest({ provisional: true });
  if (!manifest) throw new Error(`no ${DEFAULT_FILE} in ${WASM_DIR}`);
  console.log(`${manifest.file} ${manifest.sha256}`);
}
