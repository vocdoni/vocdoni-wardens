import { defineConfig } from 'vitest/config';
import { readManifest } from './scripts/wasm-manifest.mjs';

// The pin of a wasm/ build, when there is one; without it the real-WASM tests are skipped.
const manifest = readManifest({ provisional: true });

export default defineConfig({
  define: manifest ? { __WARDENS_WASM_SHA256__: JSON.stringify(manifest.sha256) } : {},
  test: {
    globals: true,
    environment: 'node',
    include: ['test/**/unit/**/*.test.ts'],
    globalSetup: ['test/helpers/globalSetup.ts'],
    testTimeout: 30_000,
  },
});
