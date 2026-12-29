import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

/** Where the global setup bundles the worker entries and the child scripts (git-ignored). */
export const CACHE = here('../../node_modules/.cache/wardens-sdk-test/');

/** The smallest valid module: what the fake glue is "compiled" from. */
export const FAKE_WASM = new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
export const FAKE_SHA256 = createHash('sha256').update(FAKE_WASM).digest('hex');

export const FAKE_WORKER = `${CACHE}worker.fake.mjs`;
export const REAL_WORKER = `${CACHE}worker.real.mjs`;
export const FAKE_CHILD = `${CACHE}child.fake.mjs`;
export const REAL_CHILD = `${CACHE}child.real.mjs`;

const MANIFEST = here('../../wasm/manifest.json');

/** The wasm/ build (scripts/sdk-wasm-build.sh), when there is one: the real-WASM tests need it. */
export const REAL = existsSync(MANIFEST)
  ? (() => {
      const { file, sha256 } = JSON.parse(readFileSync(MANIFEST, 'utf8')) as {
        file: string;
        sha256: string;
      };
      return { wasm: here(`../../wasm/${file}`), sha256 };
    })()
  : null;

/** The real `.wasm`; empty without a wasm/ build, where the tests using it are skipped. */
export const REAL_WASM = REAL?.wasm ?? '';
