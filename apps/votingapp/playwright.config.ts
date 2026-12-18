import { defineConfig, devices } from '@playwright/test'

/** `pnpm e2e` runs against a deployed test network (e2e/env.ts); docker/e2e.sh drives it in strict mode. */
const strict = process.env.E2E_STRICT === '1'
const output = process.env.E2E_OUTPUT_DIR

export default defineConfig({
  testDir: './e2e',
  outputDir: output ? `${output}/test-results` : './test-results',
  // One election after the other: they share the gate's limits and the results file.
  fullyParallel: false,
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  reporter: [
    ['list'],
    ...(process.env.CI || output
      ? [['html', { open: 'never', outputFolder: output ? `${output}/report` : undefined }] as const]
      : []),
    ...(strict ? [['./e2e/strict-reporter.ts'] as const] : []),
  ],
  // A whole vote: the election opens, ballots go in, the guardians count, the page checks the result.
  timeout: 600_000,
  expect: { timeout: 30_000 },
  use: {
    baseURL: process.env.VOTINGAPP_URL ?? 'http://localhost:8090',
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'], viewport: { width: 1280, height: 900 } } }],
})
