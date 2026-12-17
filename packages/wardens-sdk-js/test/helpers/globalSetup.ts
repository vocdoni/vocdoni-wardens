import { build, type BuildOptions } from 'esbuild';
import { mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  CACHE,
  FAKE_CHILD,
  FAKE_SHA256,
  FAKE_WORKER,
  REAL,
  REAL_CHILD,
  REAL_WORKER,
} from './runtimeEnv';

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

// Node workers and child processes run JavaScript: the entries are bundled from the sources.
const bundle = (entry: string, outfile: string, options: BuildOptions = {}) =>
  build({
    entryPoints: [here(entry)],
    outfile,
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    logLevel: 'error',
    ...options,
  });

const pin = (sha256: string) => ({ define: { __WARDENS_WASM_SHA256__: JSON.stringify(sha256) } });

export default async function setup() {
  if (!REAL) {
    console.warn(
      'wasm/ is not built (scripts/sdk-wasm-build.sh): the real-WASM runtime tests are skipped'
    );
  }
  mkdirSync(CACHE, { recursive: true });
  const fakeGlue = { alias: { '#wasm-glue': here('./fakeGlue.ts') } };
  await Promise.all([
    bundle('../../src/runtime/worker.node.ts', FAKE_WORKER, fakeGlue),
    bundle('../fixtures/runtimeChild.ts', FAKE_CHILD, { ...fakeGlue, ...pin(FAKE_SHA256) }),
    ...(REAL
      ? [
          bundle('../../src/runtime/worker.node.ts', REAL_WORKER),
          bundle('../fixtures/runtimeChild.ts', REAL_CHILD, pin(REAL.sha256)),
        ]
      : []),
  ]);
}
