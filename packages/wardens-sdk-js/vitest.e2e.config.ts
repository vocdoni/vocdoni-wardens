import { defineConfig } from 'vitest/config';
import { readManifest } from './scripts/wasm-manifest.mjs';

// The pin of the wasm/ build the verifying tests run on; without one they are skipped.
const manifest = readManifest();

// Against live hubs (README "Development"): hub.test.ts needs HUB_URL, network.test.ts WARDENS_E2E=1.
export default defineConfig({
  define: manifest ? { __WARDENS_WASM_SHA256__: JSON.stringify(manifest.sha256) } : {},
  test: {
    globals: true,
    environment: 'node',
    include: ['test/e2e/**/*.test.ts'],
    testTimeout: 10 * 60_000,
    hookTimeout: 60_000,
    fileParallelism: false,
  },
});
