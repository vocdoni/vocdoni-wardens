/**
 * The page gallery: main pages in light and dark, at desktop and phone width, against the mock
 * hubs. Run with `pnpm screenshots`; files go to SCREENSHOT_DIR (default ./test-results/screens).
 */
import { test, type Page } from '@playwright/test'
import path from 'node:path'
import { MOCK_HUBS, mockElection, mockReceipt, mockReceiptCode, mockTrustedList, pkgDigestAt } from '../src/mocks/fixtures'

const DIR = process.env.SCREENSHOT_DIR ?? path.join('test-results', 'screens')
const [stock, verified] = MOCK_HUBS
const stockMain = mockElection(stock, 'main')
const verifiedMain = mockElection(verified, 'main')
const board = mockElection(stock, 'board')

const VIEWPORTS = { desktop: { width: 1440, height: 900 }, mobile: { width: 390, height: 844 } }

const useHubAndList = async (page: Page, hub: typeof stock, withList: boolean) => {
  await page.addInitScript(
    ({ url, text, withList: store }) => {
      localStorage.setItem('wardens-explorer.hubUrl', url)
      if (store) {
        localStorage.setItem(
          'wardens-explorer.trust.v1',
          JSON.stringify({ [url]: { selection: 'user', user: { text, sha256: '', wardens: 3, origin: 'paste', savedAt: '2026-12-16T12:00:00Z' } } })
        )
      } else {
        localStorage.setItem('wardens-explorer.trust.v1', JSON.stringify({ [url]: { selection: 'none' } }))
      }
    },
    { url: hub.url, text: mockTrustedList(hub), withList }
  )
}

interface Shot {
  name: string
  hub: typeof stock
  path: string
  list?: boolean
  act?: (page: Page) => Promise<void>
}

const verify = async (page: Page, button: RegExp) => {
  await page.getByRole('button', { name: button }).click()
  await page.getByTestId('verification-report').waitFor()
}

const SHOTS: Shot[] = [
  { name: 'dashboard', hub: stock, path: '/' },
  { name: 'dashboard-verified-hub', hub: verified, path: '/' },
  { name: 'elections', hub: stock, path: '/elections' },
  { name: 'elections-failed', hub: stock, path: '/elections?state=failed' },
  { name: 'election-stock', hub: stock, path: `/elections/${stockMain.electionId}` },
  {
    name: 'election-verified-verdict',
    hub: verified,
    path: `/elections/${verifiedMain.electionId}`,
    act: (page) => verify(page, /Verify this election|Verify again/),
  },
  {
    name: 'election-self-consistency',
    hub: stock,
    path: `/elections/${stockMain.electionId}`,
    list: false,
    act: (page) => verify(page, /Run a self-consistency check/),
  },
  {
    name: 'election-refuted',
    hub: stock,
    path: `/elections/${mockElection(stock, 'tampered').electionId}`,
    act: (page) => verify(page, /Verify this election|Verify again/),
  },
  {
    name: 'election-failed-verified',
    hub: stock,
    path: `/elections/${mockElection(stock, 'inconsistent').electionId}`,
    act: (page) => verify(page, /Verify this election|Verify again/),
  },
  { name: 'election-too-large', hub: stock, path: `/elections/${mockElection(stock, 'huge').electionId}` },
  { name: 'election-open', hub: verified, path: `/elections/${mockElection(verified, 'open').electionId}` },
  { name: 'batch', hub: verified, path: `/elections/${verifiedMain.electionId}/batches/0` },
  { name: 'ballot-superseded', hub: verified, path: `/elections/${verifiedMain.electionId}/ballots/${pkgDigestAt(verifiedMain, [0, 2])}` },
  {
    name: 'verify-receipt',
    hub: verified,
    path: '/verify',
    act: async (page) => {
      await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(verifiedMain, [2, 1]), null, 2))
      await page.getByRole('button', { name: 'Check this code' }).click()
      await page.getByRole('button', { name: 'Run the light check' }).click()
      await page.getByTestId('verification-report').waitFor()
    },
  },
  { name: 'verify-code', hub: verified, path: `/verify#${mockReceiptCode(verifiedMain, [2, 1])}` },
  { name: 'wardens', hub: stock, path: '/wardens' },
  { name: 'warden', hub: stock, path: `/wardens/${stock.wardens[0].wardenId}` },
  { name: 'how-it-works', hub: stock, path: '/how-it-works' },
  { name: 'election-questions', hub: stock, path: `/elections/${board.electionId}` },
  { name: 'election-questions-checked', hub: stock, path: `/elections/${board.electionId}`, act: (page) => verify(page, /Verify this election|Verify again/) },
  { name: 'election-participation', hub: stock, path: `/elections/${board.electionId}?tab=participation` },
  { name: 'election-committee', hub: verified, path: `/elections/${verifiedMain.electionId}?tab=committee` },
  { name: 'election-log', hub: verified, path: `/elections/${verifiedMain.electionId}?tab=log` },
  { name: 'election-technical', hub: verified, path: `/elections/${verifiedMain.electionId}?tab=technical` },
  { name: 'election-broken-totals', hub: stock, path: `/elections/${mockElection(stock, 'broken-totals').electionId}` },
  { name: 'election-description-mismatch', hub: stock, path: `/elections/${mockElection(stock, 'forged-description').electionId}` },
  { name: 'search', hub: stock, path: `/search?q=${stockMain.electionId}` },
  { name: 'not-found', hub: stock, path: '/nowhere' },
  {
    name: 'hub-menu',
    hub: stock,
    path: '/',
    act: async (page) => {
      await page.getByRole('button', { name: /Hub settings/ }).click()
      await page.getByLabel('Hub URL').waitFor()
    },
  },
  {
    name: 'hub-unreachable',
    hub: { ...stock, url: 'http://localhost:8799' },
    path: '/',
    list: false,
    act: (page) => page.getByText('Hub unreachable').first().waitFor(),
  },
]

for (const [size, viewport] of Object.entries(VIEWPORTS)) {
  for (const scheme of ['light', 'dark'] as const) {
    test.describe(`${size} ${scheme}`, () => {
      test.use({ viewport, colorScheme: scheme })
      for (const shot of SHOTS) {
        test(shot.name, async ({ page }) => {
          await useHubAndList(page, shot.hub, shot.list ?? true)
          await page.goto(shot.path)
          await page.getByRole('main').waitFor()
          await page.waitForLoadState('networkidle')
          await shot.act?.(page)
          // A full-page capture draws the sticky header wherever the page is scrolled to.
          await page.evaluate(() => window.scrollTo(0, 0))
          await page.waitForTimeout(250)
          await page.screenshot({ path: path.join(DIR, `${shot.name}--${size}-${scheme}.png`), fullPage: true })
        })
      }
    })
  }
}
