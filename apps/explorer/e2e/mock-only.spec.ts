/**
 * Cases only the mock can stage: a refuted and an incomplete check, a proven failure, the size
 * guard, an unreachable hub and a malformed list. Skipped against real hubs.
 */
import { expect, test, type Page } from '@playwright/test'
import { MOCK_HUBS, mockElection, mockTrustedList, pkgDigestAt, mockReceipt } from '../src/mocks/fixtures'
import { MOCK } from './env'
import { closeHubMenu, openHubMenu, pasteTrustedList, runVerification, switchHub, toggleProofs } from './helpers'

const [stock, verified] = MOCK_HUBS
const hub = (h: typeof stock) => ({ name: h.verified ? ('verified' as const) : ('stock' as const), url: h.url, verified: h.verified })

test.skip(!MOCK, 'needs the mock hubs (E2E_MOCK=1)')
test.use({ viewport: { width: 1440, height: 900 } })

const open = async (page: Page, h: typeof stock, key: string) => {
  await page.goto('/')
  await switchHub(page, hub(h))
  await pasteTrustedList(page, mockTrustedList(h))
  await page.goto(`/elections/${mockElection(h, key).electionId}`)
}

test('a refuted check is red, gives the reason and shows no tally', async ({ page }) => {
  await open(page, stock, 'tampered')
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Refuted')
  await expect(badge).toHaveAttribute('data-tone', 'red')
  await expect(page.getByTestId('report-error')).toContainText('does not open its commitment sum')
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
})

test('an incomplete check claims nothing', async ({ page }) => {
  await open(page, stock, 'cutoff')
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Incomplete')
  await expect(page.getByTestId('verification-report')).toContainText('says nothing about the election')
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
})

test('a proven failure reads "verified: the election failed"', async ({ page }) => {
  await open(page, stock, 'inconsistent')
  await expect(page.getByText('No tally: the election failed')).toBeVisible()
  await expect(page.locator('ol > li[data-status="failed"]')).toContainText('Tallying failed: partial sums disagree')
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Verified: the election failed')
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
})

test('an election that is still open is "not closed yet", and a wrong list is refuted', async ({ page }) => {
  await open(page, verified, 'open')
  await expect(page.locator('ol > li[data-status="current"]')).toContainText('Voting')
  await expect(page.getByText('No tally yet')).toBeVisible()
  await expect(await runVerification(page)).toHaveText('Not closed yet')

  // The stock hub's wardens are not the verified hub's: the key set does not check out.
  await pasteTrustedList(page, mockTrustedList(stock))
  await expect(page.getByTestId('verification-report')).toHaveCount(0)
  await expect(await runVerification(page)).toHaveText('Refuted')
  await expect(page.getByTestId('report-error')).toContainText('is not in the trusted list')
})

test('the size guard refuses large elections and points to the CLI', async ({ page }) => {
  await open(page, stock, 'huge')
  await expect(page.getByTestId('verification-too-large')).toContainText('250,000 ballots')
  await expect(page.getByTestId('verification-too-large')).toContainText('wardens-cli verify election')
  await expect(page.getByRole('button', { name: /Verify this election/ })).toBeDisabled()

  // 3,000 ballots: allowed without proofs, refused with every proof checked.
  await open(page, verified, 'many-proofs')
  await expect(page.getByRole('button', { name: /Verify this election/ })).toBeEnabled()
  await toggleProofs(page)
  await expect(page.getByTestId('verification-too-large')).toContainText('limit is 2,000')
  await expect(page.getByTestId('verification-too-large')).toContainText('--proofs')
  await expect(page.getByRole('button', { name: /Verify this election/ })).toBeDisabled()
})

test('a running check shows progress and can be cancelled', async ({ page }) => {
  await open(page, verified, 'many-proofs')
  await page.getByRole('button', { name: /Verify this election/ }).click()
  await expect(page.getByTestId('verification-progress')).toContainText(/Batch \d+ of 12/)
  await page.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByTestId('verdict-badge')).toHaveText('Cancelled')
  // The worker was discarded; the next run starts a new one and completes.
  await expect(await runVerification(page)).toHaveText('Verified')
})

test('an unreachable hub says so, and a bad hub URL is refused', async ({ page }) => {
  await page.goto('/')
  let menu = await openHubMenu(page)
  await menu.getByLabel('Hub URL').fill('javascript:alert(1)')
  await menu.getByRole('button', { name: 'Connect' }).click()
  await expect(menu.getByText('the hub URL must start with http:// or https://')).toBeVisible()
  await expect(menu.getByTestId('current-hub')).toHaveText(stock.url)

  await menu.getByLabel('Hub URL').fill('http://localhost:8799')
  await menu.getByRole('button', { name: 'Connect' }).click()
  await expect(menu.getByTestId('current-hub')).toHaveText('http://localhost:8799')
  await closeHubMenu(page)
  await expect(page.getByRole('main')).toContainText(
    'http://localhost:8799 is unreachable, or not a hub that serves the explorer (CORS).'
  )
  menu = await openHubMenu(page)
  await menu.getByRole('button', { name: 'Reset to default' }).click()
  await expect(menu.getByTestId('current-hub')).toHaveText(stock.url)
})

test('a malformed list is rejected and the lists stay per hub', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await pasteTrustedList(page, mockTrustedList(stock))
  let menu = await openHubMenu(page)
  const sha = await menu.getByTestId('trust-sha256').textContent()

  await menu.getByRole('button', { name: 'Paste a list' }).click()
  await menu.getByLabel('Trusted wardens list', { exact: true }).fill('this is not a list')
  await menu.getByRole('button', { name: 'Save list' }).click()
  await expect(menu.getByText(/Not saved\. line 1/)).toBeVisible()
  await expect(menu.getByTestId('trust-sha256')).toHaveText(sha!)
  await closeHubMenu(page)

  // The verified hub has its own anchor: the operator's list, never the stock hub's.
  await switchHub(page, hub(verified))
  menu = await openHubMenu(page)
  await expect(menu.getByTestId('trust-summary')).toHaveAttribute('data-trust-source', 'config')
  await expect(menu.getByTestId('trust-sha256')).not.toHaveText(sha!)
})

test('ballot statuses and a superseded receipt', async ({ page }) => {
  const main = mockElection(verified, 'main')
  await page.goto('/')
  await switchHub(page, hub(verified))
  await pasteTrustedList(page, mockTrustedList(verified))
  for (const [digest, status] of [
    [main.quarantined[0], 'quarantined'],
    [main.rejected[0].pkgDigest, 'rejected'],
    [pkgDigestAt(main, [1, 0]), 'logged'],
  ] as const) {
    await page.goto(`/elections/${main.electionId}/ballots/${digest}`)
    await expect(page.getByTestId('ballot-status')).toHaveAttribute('data-status', status)
  }
  await expect(page.getByTestId('ballot-status')).toContainText('Excluded')

  await page.goto('/verify')
  await page.getByLabel('Receipt file contents').fill(JSON.stringify(mockReceipt(main, [0, 2])))
  await page.getByRole('button', { name: 'Use this receipt' }).click()
  // The light check proves the absence only; the full check tells why.
  await page.getByRole('button', { name: 'Run the light check' }).click()
  await expect(page.getByTestId('verdict-badge')).toHaveText('Checked: not in the counted set')
  await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', 'false')
  await expect(page.getByTestId('receipt-fate')).toContainText('The light check cannot tell why')
  await page.getByRole('button', { name: 'Run the full check' }).click()
  await expect(page.getByTestId('receipt-fate')).toContainText('the same voter cast a later ballot', { timeout: 15_000 })

  await page.getByLabel('Receipt file contents').fill('{"electionId": "abc"}')
  await page.getByRole('button', { name: 'Use this receipt' }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'the receipt' })).toBeVisible()
})
