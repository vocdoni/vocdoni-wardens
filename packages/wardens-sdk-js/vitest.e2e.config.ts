import { defineConfig } from 'vitest/config';

// Against live hubs (test/e2e/README.md); every test is skipped unless HUB_URL is set.
export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['test/e2e/**/*.test.ts'],
    testTimeout: 10 * 60_000,
    hookTimeout: 60_000,
    fileParallelism: false,
  },
});
