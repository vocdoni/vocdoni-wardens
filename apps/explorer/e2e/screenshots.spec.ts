/**
 * The page gallery: main pages in light and dark, at desktop and phone width, against the mock
 * hubs. Run with `pnpm screenshots`; files go to SCREENSHOT_DIR (default ./test-results/screens).
 */
import { expect, test, type Page } from '@playwright/test'
import path from 'node:path'
import { MOCK_HUBS, mockElection, mockReceipt, mockReceiptCode, mockTrustedList, pkgDigestAt } from '../src/mocks/fixtures'

const DIR = process.env.SCREENSHOT_DIR ?? path.join('test-results', 'screens')
const [main, second] = MOCK_HUBS
const census = mockElection(main, 'main')
const secondMain = mockElection(second, 'main')
const board = mockElection(main, 'board')

const VIEWPORTS = { desktop: { width: 1440, height: 900 }, mobile: { width: 390, height: 844 } }

const useHubAndList = async (page: Page, hub: typeof main, withList: boolean) => {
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
  hub: typeof main
  path: string
  list?: boolean
  act?: (page: Page) => Promise<void>
}

const verify = async (page: Page, button: RegExp) => {
  await page.getByRole('button', { name: button }).click()
  await page.getByTestId('verification-report').waitFor()
}

const VERIFY = /Verify this election|Verify again/
const election = (key: string, hub = main) => `/elections/${mockElection(hub, key).electionId}`

const SHOTS: Shot[] = [
  { name: 'dashboard', hub: main, path: '/' },
  { name: 'dashboard-second-hub', hub: second, path: '/' },
  { name: 'elections', hub: main, path: '/elections' },
  { name: 'elections-failed', hub: main, path: '/elections?state=failed' },
  { name: 'election-census', hub: main, path: `/elections/${census.electionId}?check=manual` },
  { name: 'election-census-verdict', hub: main, path: `/elections/${census.electionId}?check=manual`, act: (page) => verify(page, VERIFY) },
  {
    name: 'election-census-proofs',
    hub: main,
    path: `/elections/${census.electionId}?check=manual`,
    act: async (page) => {
      await page.locator('label').filter({ hasText: 'Check every ballot proof' }).click()
      await verify(page, VERIFY)
    },
  },
  {
    name: 'election-self-consistency',
    hub: main,
    path: `/elections/${census.electionId}?check=manual`,
    list: false,
    act: (page) => verify(page, /Run a self-consistency check/),
  },
  { name: 'election-refuted', hub: main, path: election('tampered'), act: (page) => verify(page, VERIFY) },
  { name: 'election-failed-verified', hub: main, path: election('inconsistent'), act: (page) => verify(page, VERIFY) },
  { name: 'election-too-large', hub: main, path: election('huge') },
  { name: 'election-open', hub: second, path: election('open', second) },
  {
    name: 'election-no-policy-proofs',
    hub: second,
    path: `${election('lost-policy', second)}?check=manual`,
    act: async (page) => {
      await page.locator('label').filter({ hasText: 'Check every ballot proof' }).click()
      await verify(page, VERIFY)
    },
  },
  { name: 'batch', hub: second, path: `/elections/${secondMain.electionId}/batches/0` },
  { name: 'ballot-superseded', hub: second, path: `/elections/${secondMain.electionId}/ballots/${pkgDigestAt(secondMain, [0, 2])}` },
  {
    name: 'verify-receipt',
    hub: second,
    path: '/verify',
    act: async (page) => {
      await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(secondMain, [2, 1]), null, 2))
      await page.getByRole('button', { name: 'Check this code' }).click()
      await page.getByRole('button', { name: 'Run the light check' }).click()
      await page.getByTestId('verification-report').waitFor()
    },
  },
  { name: 'verify-code', hub: second, path: `/verify#${mockReceiptCode(secondMain, [2, 1])}` },
  { name: 'wardens', hub: main, path: '/wardens' },
  { name: 'warden', hub: main, path: `/wardens/${main.wardens[0].wardenId}` },
  { name: 'how-it-works', hub: main, path: '/how-it-works' },
  { name: 'election-single', hub: main, path: `${election('board')}?check=manual` },
  { name: 'election-single-checked', hub: main, path: election('board'), act: (page) => verify(page, VERIFY) },
  { name: 'election-multiple', hub: main, path: `${election('projects')}?check=manual` },
  { name: 'election-ranked', hub: main, path: `${election('days')}?check=manual` },
  { name: 'election-yesno', hub: main, path: `${election('motions')}?check=manual` },
  {
    name: 'election-yesno-proofs-audit',
    hub: main,
    path: `${election('motions')}?check=manual`,
    act: async (page) => {
      await page.locator('label').filter({ hasText: 'Check every ballot proof' }).click()
      await verify(page, VERIFY)
      await page.getByText('For auditors: details of this check').click()
      await page.getByTestId('report-warnings').waitFor()
    },
  },
  {
    name: 'election-legacy-freeze-technical',
    hub: second,
    path: `${election('lost-policy', second)}?check=manual`,
    act: async (page) => {
      await verify(page, VERIFY)
      await page.getByTestId('election-tabs').getByRole('tab', { name: 'Technical', exact: true }).click()
      await page.getByTestId('protocol-bodies-bound').waitFor()
    },
  },
  { name: 'election-yesno-technical', hub: main, path: `${election('motions')}?tab=technical&check=manual` },
  { name: 'election-participation', hub: main, path: `/elections/${board.electionId}?tab=participation` },
  { name: 'election-committee', hub: second, path: `/elections/${secondMain.electionId}?tab=committee` },
  { name: 'election-log', hub: second, path: `/elections/${secondMain.electionId}?tab=log` },
  { name: 'election-technical', hub: main, path: `/elections/${census.electionId}?tab=technical&check=manual` },
  { name: 'election-broken-totals', hub: main, path: election('broken-totals') },
  { name: 'election-description-mismatch', hub: main, path: election('forged-description') },
  { name: 'search', hub: main, path: `/search?q=${census.electionId}` },
  { name: 'not-found', hub: main, path: '/nowhere' },
  {
    name: 'hub-menu',
    hub: main,
    path: '/',
    act: async (page) => {
      await page.getByRole('button', { name: /Hub settings/ }).click()
      await page.getByLabel('Hub URL').waitFor()
    },
  },
  {
    name: 'hub-unreachable',
    hub: { ...main, url: 'http://localhost:8799' },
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
          // The mocks answer without the network, so "idle" can come before a skeleton is replaced.
          await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
          // A full-page capture draws the sticky header wherever the page is scrolled to.
          await page.evaluate(() => window.scrollTo(0, 0))
          await page.waitForTimeout(250)
          await page.screenshot({ path: path.join(DIR, `${shot.name}--${size}-${scheme}.png`), fullPage: true })
        })
      }
    })
  }
}
