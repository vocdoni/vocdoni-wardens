/**
 * Cases only the mock can stage: a refuted and an incomplete check, a proven failure, the size
 * guard, an unreachable hub and a malformed list. Skipped against real hubs.
 */
import { expect, test, type Page } from '@playwright/test'
import { MOCK_HUBS, mockElection, mockTrustedList, otherParamsHexOf, pkgDigestAt, mockReceipt } from '../src/mocks/fixtures'
import { MOCK } from './env'
import {
  closeHubMenu,
  openHubMenu,
  openTab,
  pasteTrustedList,
  runVerification,
  switchHub,
  tallyIn,
  toggleProofs,
  useNoList,
} from './helpers'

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
  await expect(page.getByText('No results: the election failed')).toBeVisible()
  await expect(page.getByTestId('election-timeline').locator('[data-status="failed"]')).toContainText(/Election failed.*Partial sums disagree/)
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Verified: the election failed')
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
})

test('an election that is still open is "not closed yet", and a wrong list is refuted', async ({ page }) => {
  await open(page, verified, 'open')
  await expect(page.getByTestId('election-timeline').locator('[data-status="current"]')).toContainText('Voting open')
  // A hub before schema 17 keeps no step times: the page says so instead of failing.
  await expect(page.getByTestId('timeline-note')).toContainText('not available on this hub')
  await expect(page.getByText('No results yet')).toBeVisible()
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

test('a verified election whose policy the hub does not serve shows its tally as packed lanes, and says so', async ({ page }) => {
  const e = mockElection(verified, 'many-proofs')
  await open(page, verified, 'many-proofs')
  const result = page.getByTestId('tally-undecoded')
  await expect(result).toContainText('Shown as packed lanes, not ballot fields')
  await expect(result).toContainText('this hub serves no ballot policy')
  expect(await tallyIn(page, 'Packed lanes reported by the hub')).toEqual(e.tally)
  await expect(result.getByText('Lane 0')).toBeVisible()
  await expect(page.getByLabel('Tally reported by the hub')).toHaveCount(0)

  // The check's tally is lanes too: nothing is decoded with a policy that is not there.
  await expect(await runVerification(page)).toHaveText('The count is correct')
  expect(await tallyIn(page, 'Packed lanes computed by the check')).toEqual(e.tally)
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
  await openTab(page, 'Technical')
  await expect(page.getByTestId('ballot-mode')).toContainText('The ballot’s fields and rules are not shown')
  await expect(page.getByTestId('ballot-mode').getByTestId('packed-lanes')).toHaveText(String(e.numFields))
})

test('a running check shows progress and can be cancelled', async ({ page }) => {
  await open(page, verified, 'many-proofs')
  await page.getByRole('button', { name: /Verify this election/ }).click()
  await expect(page.getByTestId('verification-progress')).toContainText(/group \d+ of 12/)
  await page.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByTestId('verdict-badge')).toHaveText('Cancelled')
  // The worker was discarded; the next run starts a new one and completes.
  await expect(await runVerification(page)).toHaveText('The count is correct')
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
    'http://localhost:8799 is unreachable, or not a hub that serves this explorer (CORS).'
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

  // Retried as in pasteTrustedList: the menu's content can shift under the pointer.
  const field = menu.getByLabel('Trusted wardens list', { exact: true })
  await expect(async () => {
    if (!(await field.isVisible())) await menu.getByRole('button', { name: 'Paste a list' }).click()
    await expect(field).toBeVisible({ timeout: 1_000 })
  }).toPass()
  await field.fill('this is not a list')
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
  await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(main, [0, 2])))
  await page.getByRole('button', { name: 'Check this code' }).click()
  // The light check proves the absence only; the full check tells why.
  await page.getByRole('button', { name: 'Run the light check' }).click()
  await expect(page.getByTestId('verdict-badge')).toHaveText('Checked: this ballot is not counted')
  await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', 'false')
  await expect(page.getByTestId('receipt-fate')).toContainText('The light check cannot tell why')
  await page.getByRole('button', { name: 'Run the full check' }).click()
  await expect(page.getByTestId('receipt-fate')).toContainText('the same voter cast a later ballot', { timeout: 15_000 })
  // Replaced by the voter's own later vote: a neutral tag, never a red "Not counted", and what to do.
  await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-tone', 'gray')
  await expect(page.getByTestId('receipt-fate')).toContainText('Replaced by a newer vote from the same voter')
  await expect(page.getByTestId('receipt-fate').getByTestId('replaced-advice')).toContainText('Nothing to do if you voted again: only the latest ballot counts.')

  await page.getByLabel('Verification code or receipt').fill('{"electionId": "abc"}')
  await page.getByRole('button', { name: 'Check this code' }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'the receipt' })).toBeVisible()
})

test('a receipt of other params is a warning that it does not match, never refuted', async ({ page }) => {
  const main = mockElection(verified, 'main')
  await page.goto('/')
  await switchHub(page, hub(verified))
  await pasteTrustedList(page, mockTrustedList(verified))
  await page.goto('/verify')
  await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(main, [0, 0], otherParamsHexOf(main))))
  await page.getByRole('button', { name: 'Check this code' }).click()
  for (const run of ['Run the light check', 'Run the full check']) {
    await page.getByRole('button', { name: run }).click()
    const badge = page.getByTestId('verdict-badge')
    await expect(badge).toHaveText("This receipt does not match the election's signed parameters", { timeout: 15_000 })
    await expect(badge).toHaveAttribute('data-tone', 'orange')
    await expect(page.getByTestId('verification-report')).toHaveAttribute('data-verdict', 'incomplete')
    await expect(page.getByTestId('receipt-fate')).toHaveCount(0)
  }
})

test('a self-consistency check of a receipt never shows a green "Counted"', async ({ page }) => {
  const main = mockElection(verified, 'main')
  await page.goto('/')
  await switchHub(page, hub(verified))
  await useNoList(page)
  await page.goto('/verify')
  await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(main, [1, 1])))
  await page.getByRole('button', { name: 'Check this code' }).click()
  await page.getByRole('button', { name: 'Run the full check against the hub’s list' }).click()
  const fate = page.getByTestId('receipt-fate')
  await expect(fate).toHaveAttribute('data-counted', 'true', { timeout: 15_000 })
  await expect(fate).toHaveAttribute('data-tone', 'orange')
  await expect(fate).toContainText("Counted according to this hub's own warden list")
  await expect(fate).toContainText('This is not an independent check.')
  await expect(page.getByTestId('verdict-badge')).toHaveAttribute('data-tone', 'orange')
})

test('pages that show no trust anchor load no verifier', async ({ page }) => {
  // The mock verifier stands in for the WASM worker: no worker means no module was loaded.
  // The stock hub opens first, with the operator's list selected.
  const workers: string[] = []
  page.on('worker', (w) => workers.push(w.url()))
  await page.goto('/elections')
  await expect(page.getByRole('table', { name: 'Elections' }).getByRole('link').first()).toBeVisible()
  await page.goto('/')
  await expect(page.getByRole('main')).toContainText('Elections')
  expect(workers).toEqual([])
  await page.goto(`/elections/${mockElection(stock, 'main').electionId}`)
  await expect(page.getByTestId('trust-summary')).toHaveAttribute('data-trust-status', 'ready')
  expect(workers.length).toBeGreaterThan(0)
})
