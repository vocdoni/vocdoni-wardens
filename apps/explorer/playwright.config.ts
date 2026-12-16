import { defineConfig, devices } from '@playwright/test'

/** `pnpm e2e` runs against a deployed explorer and real hubs (e2e/env.ts); `pnpm e2e:mock` against vite with the mocks. */
const mock = process.env.E2E_MOCK === '1'
const MOCK_PORT = Number(process.env.E2E_MOCK_PORT ?? 3100)
const MOCK_STOCK = 'http://localhost:8700'
const MOCK_VERIFIED = 'http://localhost:8701'

export default defineConfig({
  testDir: './e2e',
  outputDir: './test-results',
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  // A real in-browser verification of a small election takes seconds; proofs take longer.
  timeout: mock ? 30_000 : 180_000,
  expect: { timeout: mock ? 5_000 : 20_000 },
  use: {
    baseURL: process.env.EXPLORER_URL ?? `http://localhost:${mock ? MOCK_PORT : 8080}`,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    { name: 'chromium', use: { ...devices['Desktop Chrome'] }, testIgnore: /screenshots\.spec\.ts/ },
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
