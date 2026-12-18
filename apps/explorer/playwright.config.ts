import { defineConfig, devices } from '@playwright/test'

/** `pnpm e2e` runs against a deployed explorer and real hubs (e2e/env.ts); `pnpm e2e:mock` against vite with the mocks. */
const mock = process.env.E2E_MOCK === '1'
// docker/e2e.sh: every test must run (a skip fails), and results go to its shared volume.
const strict = process.env.E2E_STRICT === '1'
const output = process.env.E2E_OUTPUT_DIR
const MOCK_PORT = Number(process.env.E2E_MOCK_PORT ?? 3100)
const MOCK_STOCK = 'http://localhost:8700'
const MOCK_VERIFIED = 'http://localhost:8701'

export default defineConfig({
  testDir: './e2e',
  outputDir: output ? `${output}/test-results` : './test-results',
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: [
    ['list'],
    ...(process.env.CI || output
      ? [['html', { open: 'never', outputFolder: output ? `${output}/report` : undefined }] as const]
      : []),
    ...(strict ? [['./e2e/strict-reporter.ts'] as const] : []),
  ],
  // A real in-browser verification of a small election takes seconds; proofs take longer.
  timeout: mock ? 30_000 : 180_000,
  expect: { timeout: mock ? 5_000 : 20_000 },
  use: {
    baseURL: process.env.EXPLORER_URL ?? `http://localhost:${mock ? MOCK_PORT : 8080}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
      // The mock-only cases skip themselves against real hubs, which strict mode would count as failures.
      testIgnore: strict ? /(screenshots|mock-only|described)\.spec\.ts/ : /(screenshots|described)\.spec\.ts/,
    },
    // The elections the voting app's suite made: docker/e2e.sh runs it after that suite.
    ...(process.env.E2E_DESCRIBED_FILE
      ? [{ name: 'described', use: { ...devices['Desktop Chrome'] }, testMatch: /described\.spec\.ts/ }]
      : []),
    // Only with SCREENSHOTS=1 (`pnpm screenshots`): writes the page gallery to SCREENSHOT_DIR.
    ...(process.env.SCREENSHOTS === '1'
      ? [{ name: 'screenshots', use: { ...devices['Desktop Chrome'] }, testMatch: /screenshots\.spec\.ts/ }]
      : []),
  ],
  webServer: mock
    ? {
        // vite directly, so the suite does not depend on how pnpm is installed.
        command: `node_modules/.bin/vite --port ${MOCK_PORT} --strictPort`,
        url: `http://localhost:${MOCK_PORT}`,
        reuseExistingServer: !process.env.CI,
        env: {
          VITE_API_MOCK: '1',
          VITE_VERIFY_MOCK: '1',
          VITE_HUB_URL: MOCK_STOCK,
          VITE_HUBS: `Stock hub=${MOCK_STOCK}|${MOCK_STOCK}/mock/trusted.txt,Verified hub=${MOCK_VERIFIED}|${MOCK_VERIFIED}/mock/trusted.txt`,
        },
      }
    : undefined,
})
