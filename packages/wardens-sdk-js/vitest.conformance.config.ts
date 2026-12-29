import { defineConfig } from 'vitest/config';
import { readManifest } from './scripts/wasm-manifest.mjs';

// The shipped wasm and its pin: the suite checks what users get, so there is no fallback.
const manifest = readManifest();
if (!manifest) throw new Error('no wasm/manifest.json: run scripts/sdk-wasm-build.sh first');

export default defineConfig({
  define: { __WARDENS_WASM_SHA256__: JSON.stringify(manifest.sha256) },
  test: {
    globals: true,
    environment: 'node',
    include: ['test/conformance/**/*.test.ts'],
    globalSetup: ['test/helpers/globalSetup.ts'],
    // Verified ballots are proved in wasm.
    testTimeout: 600_000,
    hookTimeout: 600_000,
    fileParallelism: false,
  },
});
