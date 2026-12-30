import { defineConfig } from 'vitest/config';

// Slow, networked suites: one at a time, since they share the packed install in test/loading/.work.
export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['test/loading/*.test.ts', 'test/browser/*.test.ts'],
    fileParallelism: false,
    testTimeout: 180_000,
    hookTimeout: 300_000,
  },
});
