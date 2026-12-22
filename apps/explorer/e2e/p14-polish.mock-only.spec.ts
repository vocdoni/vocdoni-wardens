/**
 * The protocol 14 polish against the mock hubs: verifier warnings in plain words, results that fit
 * a phone, the protocol rows of the technical view and the layout label in the header.
 */
import { expect, test, type Locator, type Page } from '@playwright/test'
import { MOCK_HUBS, mockElection, mockHex, mockTrustedList } from '../src/mocks/fixtures'
import { expectAccessible } from './axe'
import { asHub, MOCK } from './env'
import { openTab, pasteTrustedList, runVerification, switchHub, toggleProofs } from './helpers'

const [main, second] = MOCK_HUBS
const DESKTOP = { width: 1440, height: 900 }
const PHONE = { width: 390, height: 844 }

test.skip(!MOCK, 'needs the mock hubs (E2E_MOCK=1)')
test.use({ viewport: DESKTOP })

/** Picks the hub and its trusted list at desktop width, then opens the election at `viewport`. */
const open = async (page: Page, h: typeof main, key: string, viewport: typeof DESKTOP, query = '?check=manual') => {
  await page.setViewportSize(DESKTOP)
  await page.goto('/')
  await switchHub(page, asHub(h))
  await pasteTrustedList(page, mockTrustedList(h))
  await page.setViewportSize(viewport)
  await page.goto(`/elections/${mockElection(h, key).electionId}${query}`)
  await expect(page.getByTestId('election-title')).toBeVisible()
}

const box = async (node: Locator) => {
  const found = await node.boundingBox()
  expect(found, 'has a box').not.toBeNull()
  return found!
}

/** Nothing is wider than the page, and no scroll box of the results hides content to its side. */
const expectNoSidewaysScroll = async (page: Page) => {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), 'the page is not wider than the screen').toBe(true)
  const hidden = await page.getByTestId('result-block').evaluate((block) =>
    [...block.querySelectorAll<HTMLElement>('*')]
      // A 1px box is text kept for screen readers only, clipped on purpose.
      .filter((n) => n.clientWidth > 1 && getComputedStyle(n).overflowX !== 'visible' && n.scrollWidth > n.clientWidth + 1)
      .map((n) => `${n.tagName.toLowerCase()}[${n.dataset.testid ?? n.className}] ${n.scrollWidth}>${n.clientWidth}`)
  )
  expect(hidden, 'scroll boxes with content cut off').toEqual([])
}

const label = (cell: Locator) => cell.evaluate((n) => getComputedStyle(n, '::before').content)
const labelShown = (cell: Locator) => cell.evaluate((n) => getComputedStyle(n, '::before').display !== 'none')

test('on a phone each statement shows its three figures with their labels, nothing cut off', async ({ page }) => {
  await open(page, main, 'motions', PHONE)
  const motions = page.getByTestId('layout-result')
  await expect(motions.getByTestId('statement')).toHaveCount(6)
  await expectNoSidewaysScroll(page)
  for (const [testId, name] of [
    ['statement-yes', 'Approved'],
    ['statement-not-approved', 'Did not approve'],
    ['statement-share', 'Approved by'],
  ]) {
    const cell = motions.getByTestId(testId).first()
    await expect(cell).toBeVisible()
    const at = await box(cell)
    expect(at.x, `${name} starts on the screen`).toBeGreaterThanOrEqual(0)
    expect(at.x + at.width, `${name} ends on the screen`).toBeLessThanOrEqual(PHONE.width)
    expect(await label(cell)).toBe(`"${name}"`)
    expect(await labelShown(cell)).toBe(true)
  }
  // The same numbers as at any width, and still a table to a screen reader.
  await expect(motions.getByTestId('statement-yes')).toHaveText(['5', '2', '7', '0', '3', '6'])
  await expect(motions.getByTestId('statement-not-approved')).toHaveText(['2', '5', '0', '7', '4', '1'])
  await expect(motions.getByTestId('statement-share')).toHaveText(['71%', '29%', '100%', '0%', '43%', '86%'])
  await expect(motions.getByTestId('statements').getByRole('table')).toHaveCount(2)
  await expect(motions.getByRole('columnheader', { name: 'Did not approve' })).toHaveCount(2)
  await expect(motions.getByRole('row')).toHaveCount(8)
  await expect(motions.getByRole('cell')).toHaveCount(24)
  await expectAccessible(page, '/elections/:motions phone')
})

test('on a desktop the statements stay a table with its column headers', async ({ page }) => {
  await open(page, main, 'motions', DESKTOP)
  const motions = page.getByTestId('layout-result')
  const header = motions.getByRole('columnheader', { name: 'Did not approve' }).first()
  await expect(header).toBeVisible()
  expect((await box(header)).width).toBeGreaterThan(40)
  const cell = motions.getByTestId('statement-not-approved').first()
  expect(await cell.evaluate((n) => getComputedStyle(n).display)).toBe('table-cell')
  expect(await labelShown(cell)).toBe(false)
  // The figure sits under its header.
  const [h, c] = [await box(header), await box(cell)]
  expect(Math.abs(h.x + h.width - (c.x + c.width))).toBeLessThanOrEqual(1)
  await expectNoSidewaysScroll(page)
})

test('on a phone no layout’s results are cut off to the side', async ({ page }) => {
  await open(page, main, 'board', PHONE)
  for (const key of ['board', 'projects', 'days', 'broken-totals', 'forged-description']) {
    await page.goto(`/elections/${mockElection(main, key).electionId}?check=manual`)
    await expect(page.getByTestId('result-block')).toBeVisible()
    await expect(page.getByTestId('result-trust')).toBeVisible()
    await expectNoSidewaysScroll(page)
  }
})

for (const [size, viewport] of Object.entries({ desktop: DESKTOP, phone: PHONE })) {
  test(`the header names the layout beside the state (${size})`, async ({ page }) => {
    await open(page, main, 'motions', viewport)
    const layout = page.getByTestId('election-layout')
    await expect(layout).toHaveText('Yes/no statements')
    await expect(layout).toHaveAttribute('data-kind', 'yesno')
    await expect(layout).toBeInViewport({ ratio: 1 })
    // Before the id line, not after it.
    expect((await box(layout)).y).toBeLessThan((await box(page.getByTestId('election-identity'))).y)
  })

  test(`a proof check says in plain words which ballots it left out, with the verifier’s term for auditors (${size})`, async ({ page }) => {
    await open(page, main, 'motions', viewport)
    await toggleProofs(page)
    await expect(await runVerification(page)).toHaveText('The count is correct')
    const report = page.getByTestId('verification-report')
    const covers = report.getByLabel('What this check covers')
    await expect(covers).toContainText('Every counted ballot’s validity proof was re-checked in this browser.')
    await expect(covers).toContainText(
      'Ballots that do not count, because the same voter replaced them with a later ballot or because they were excluded, were not checked again, and the hub may no longer keep their proofs. They add nothing to the totals.'
    )
    await expect(covers).not.toContainText('counted set only')
    await page.getByText('For auditors: details of this check').click()
    const warning = report.getByTestId('report-warning')
    await expect(warning).toHaveCount(1)
    // The disclosure fades in: axe would measure the contrast of half-shown text.
    await report.locator('[data-scope=collapsible][data-part=content]').evaluate((n) => Promise.all(n.getAnimations().map((a) => a.finished)))
    await expect(warning.getByTestId('verifier-term')).toHaveText('proofs checked for the counted set only')
    await expect(warning.getByTestId('verifier-plain')).toContainText('The proofs of the ballots that count were checked.')
    await expect(report.getByTestId('report-consistency').getByTestId('verifier-term')).toHaveText('consistent')
    await expect(report.getByTestId('report-consistency').getByTestId('verifier-plain')).toContainText('all the pieces agree')
    await expect(report.getByTestId('report-bodies-bound')).toHaveAttribute('data-bound', 'true')
    await expectAccessible(page, `/elections/:motions proofs ${size}`)
  })

  test(`the technical view shows the protocol, the election’s proof suite, the proof sizes and the proofs root (${size})`, async ({ page }) => {
    await open(page, main, 'motions', viewport, '?tab=technical&check=manual')
    const panel = page.getByTestId('protocol-panel')
    await expect(panel.getByTestId('protocol-hub-protocol').getByTestId('protocol-value')).toHaveText('14')
    await expect(panel.getByTestId('protocol-hub-protocol')).toContainText('The same version this explorer’s verifier speaks.')
    await expect(panel.getByTestId('protocol-proof-suite').getByTestId('protocol-value')).toHaveText('b7c7 (current)')
    await expect(panel.getByTestId('protocol-ballot-size').getByTestId('protocol-value')).toHaveText(/^about 21\.0 kB each$/)
    await expect(panel.getByTestId('protocol-proof-size').getByTestId('protocol-value')).toHaveText('about 332.0 kB each')
    // The root is the hub's word, and marked so; a check only finds that the signed freeze carries one.
    const root = page.getByTestId('protocol-proofs-root')
    const value = mockHex(`${mockElection(main, 'motions').key}/proofs-root`)
    await expect(root.getByTestId('protocol-value')).toContainText(`${value.slice(0, 8)}`)
    await expect(root.getByTestId('protocol-value')).toContainText('Reported by the hub')
    await expect(root).toContainText('Shown as the hub reports it')
    await expect(page.getByRole('main')).not.toContainText('JSON API')
    await expectAccessible(page, `/elections/:motions Technical ${size}`)
    await openTab(page, 'Results')
    await runVerification(page)
    await openTab(page, 'Technical')
    await expect(root).toContainText('The check in this browser confirmed that the signed freeze carries a root; it does not compare this value.')
    await expect(root.getByTestId('protocol-value')).toContainText('Reported by the hub')
  })
}

test('an election of an earlier proof suite says so, and its freeze from before protocol 14 has no proofs root', async ({ page }) => {
  await open(page, main, 'weights', DESKTOP, '?tab=technical&check=manual')
  const suite = page.getByTestId('protocol-proof-suite')
  await expect(suite.getByTestId('protocol-value')).toHaveText('b6c5 (earlier suite)')
  await expect(suite).toContainText('They are still verified; new elections use suite b7c7.')
  const root = page.getByTestId('protocol-proofs-root')
  await expect(root.getByTestId('protocol-value')).toHaveText('None')
  await expect(root).toContainText('This freeze is from before protocol 14: it does not bind the counted ballots’ contents.')
  await expectAccessible(page, '/elections/:weights Technical')
  await openTab(page, 'Results')
  await expect(await runVerification(page)).toHaveText('The count is correct')
  await expect(page.getByLabel('What this check covers')).toContainText('This election was counted before protocol 14')
  await openTab(page, 'Technical')
  await expect(root).toContainText('The check in this browser found the same.')
})

test('a hub that reports neither the suite nor the root leaves the root to the check', async ({ page }) => {
  await open(page, second, 'lost-policy', DESKTOP)
  await expect(await runVerification(page)).toHaveText('The count is correct')
  await openTab(page, 'Technical')
  await expect(page.getByTestId('protocol-proof-suite')).toContainText('This hub does not report it.')
  const root = page.getByTestId('protocol-proofs-root')
  await expect(root.getByTestId('protocol-value')).toHaveText('None')
  await expect(root).toContainText('Found by the check in this browser: this freeze is from before protocol 14')
})
