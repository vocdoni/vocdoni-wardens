/**
 * Cases only the mock can stage: a refuted and an incomplete check, a proven failure, the size
 * guard, a lost policy, two hubs, an unreachable hub and a malformed list. Skipped against real hubs.
 */
import { expect, test, type Page } from '@playwright/test'
import { MOCK_HUBS, mockElection, mockTrustedList, otherParamsHexOf, pkgDigestAt, mockReceipt } from '../src/mocks/fixtures'
import { asHub, MOCK } from './env'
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

const [main, second] = MOCK_HUBS
const hub = asHub

test.skip(!MOCK, 'needs the mock hubs (E2E_MOCK=1)')
test.use({ viewport: { width: 1440, height: 900 } })

const open = async (page: Page, h: typeof main, key: string) => {
  await page.goto('/')
  await switchHub(page, hub(h))
  await pasteTrustedList(page, mockTrustedList(h))
  await page.goto(`/elections/${mockElection(h, key).electionId}`)
}

test('a refuted check is red, gives the reason and shows no tally', async ({ page }) => {
  await open(page, main, 'tampered')
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Refuted')
  await expect(badge).toHaveAttribute('data-tone', 'red')
  await expect(page.getByTestId('report-error')).toContainText('does not open its commitment sum')
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
})

test('an incomplete check claims nothing', async ({ page }) => {
  await open(page, main, 'cutoff')
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Incomplete')
  await expect(page.getByTestId('verification-report')).toContainText('says nothing about the election')
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
})

test('a proven failure reads "verified: the election failed"', async ({ page }) => {
  await open(page, main, 'inconsistent')
  await expect(page.getByText('No results: the election failed')).toBeVisible()
  await expect(page.getByTestId('election-timeline').locator('[data-status="failed"]')).toContainText(/Election failed.*Partial sums disagree/)
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Verified: the election failed')
  await expect(page.getByLabel('Tally computed by the check')).toHaveCount(0)
})

test('an election that is still open is "not closed yet", and a wrong list is refuted', async ({ page }) => {
  await open(page, second, 'open')
  await expect(page.getByTestId('election-timeline').locator('[data-status="current"]')).toContainText('Voting open')
  // A hub before schema 17 keeps no step times: the page says so instead of failing.
  await expect(page.getByTestId('timeline-note')).toContainText('not available on this hub')
  await expect(page.getByText('No results yet')).toBeVisible()
  await expect(await runVerification(page)).toHaveText('Not closed yet')

  // The test hub's wardens are not the second hub's: the key set does not check out.
  await pasteTrustedList(page, mockTrustedList(main))
  await expect(page.getByTestId('verification-report')).toHaveCount(0)
  await expect(await runVerification(page)).toHaveText('Refuted')
  await expect(page.getByTestId('report-error')).toContainText('is not in the trusted list')
})

test('the size guard refuses large elections and points to the CLI', async ({ page }) => {
  await open(page, main, 'huge')
  await expect(page.getByTestId('verification-too-large')).toContainText('250,000 ballots')
  await expect(page.getByTestId('verification-too-large')).toContainText('wardens-cli verify election')
  await expect(page.getByRole('button', { name: /Verify this election/ })).toBeDisabled()

  // 3,000 ballots: allowed without proofs, refused with every proof checked.
  await open(page, second, 'many-proofs')
  await expect(page.getByRole('button', { name: /Verify this election/ })).toBeEnabled()
  // What the proofs would cost is said before the reader asks for them.
  await expect(page.getByTestId('proof-cost')).toContainText('For 3,000 ballots: about 1716.6 MB more to download and about 27 seconds of work')
  await toggleProofs(page)
  await expect(page.getByTestId('verification-too-large')).toContainText('limit is 2,000')
  await expect(page.getByTestId('verification-too-large')).toContainText('--proofs')
  await expect(page.getByRole('button', { name: /Verify this election/ })).toBeDisabled()
})

test('an election whose policy the hub does not serve shows its tally as packed lanes, and says so', async ({ page }) => {
  const e = mockElection(second, 'many-proofs')
  await open(page, second, 'many-proofs')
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

test('a proof check on an election whose hub serves no policy is incomplete, and says why', async ({ page }) => {
  await open(page, second, 'lost-policy')
  await expect(await runVerification(page)).toHaveText('The count is correct')
  await expect(page.getByTestId('verdict-caveat')).toContainText('Ballot proofs not checked')
  await toggleProofs(page)
  const badge = await runVerification(page)
  await expect(badge).toHaveText('Incomplete: the ballot proofs could not be checked')
  await expect(badge).toHaveAttribute('data-tone', 'gray')
  await expect(page.getByTestId('verification-report')).toHaveAttribute('data-verdict', 'incomplete')
  await expect(page.getByTestId('verification-report')).toContainText('This hub serves no ballot policy for this election')
  await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'none')
})

test('a check of a protocol 12 freeze says the bodies are not bound by it', async ({ page }) => {
  await open(page, second, 'lost-policy')
  await expect(await runVerification(page)).toHaveText('The count is correct')
  await page.getByText('For auditors: details of this check').click()
  await expect(page.getByTestId('report-warnings')).toContainText('bodies not bound by the freeze')
  await expect(page.getByTestId('report-warnings')).toContainText('This election was counted before protocol 14')
  await expect(page.getByTestId('report-bodies-bound')).toHaveAttribute('data-bound', 'false')
})

test('a check without the ballot proofs says so; one with them does not (AC13)', async ({ page }) => {
  await open(page, main, 'board')
  await page.goto(`${page.url()}?check=manual`)
  await expect(page.getByTestId('proof-cost')).toContainText('For 9 ballots: about 5.1 MB more to download and under a second of work')
  await expect(await runVerification(page)).toHaveText('The count is correct')
  await expect(page.getByTestId('verdict-caveat')).toContainText('Ballot proofs not checked in this browser')
  await page.getByText('For auditors: details of this check').click()
  await expect(page.getByTestId('report-warnings').getByTestId('verifier-term')).toHaveText('ballot proofs not checked')
  await toggleProofs(page)
  await expect(await runVerification(page)).toHaveText('The count is correct')
  await expect(page.getByTestId('verification-report')).toContainText('Whole election, every ballot proof')
  await expect(page.getByTestId('verification-report')).toContainText('Every counted ballot’s validity proof was re-checked in this browser.')
  // In plain words on the page, and the verifier's own term beside its meaning for auditors.
  await expect(page.getByLabel('What this check covers')).toContainText('Ballots that do not count, because the same voter replaced them with a later ballot or because they were excluded, were not checked again')
  await expect(page.getByTestId('report-warning').getByTestId('verifier-term')).toHaveText('proofs checked for the counted set only')
  await expect(page.getByTestId('report-warning').getByTestId('verifier-plain')).toContainText('The proofs of the ballots that count were checked.')
  await expect(page.getByTestId('verdict-caveat')).toHaveCount(0)
})

test('hub switching changes the data and survives a reload; a configured hub in the address is not followed on the dashboard', async ({ page }) => {
  await page.goto('/')
  const title = page.getByRole('main').getByRole('heading').first()
  await switchHub(page, hub(main))
  await expect(title).toHaveText(main.name)
  await expect(page.getByTestId('tile-elections').getByTestId('figure-value')).toHaveText(String(main.elections.length))
  await switchHub(page, hub(second))
  await expect(title).toHaveText(second.name)
  await expect(page.getByTestId('tile-elections').getByTestId('figure-value')).toHaveText(String(second.elections.length))
  await page.reload()
  await expect(title).toHaveText(second.name)

  await page.goto(`/?hub=${encodeURIComponent(main.url)}&HUB_URL=${encodeURIComponent(main.url)}`)
  await expect((await openHubMenu(page)).getByTestId('current-hub')).toHaveText(second.url)
  await closeHubMenu(page)
})

test('a running check shows progress and can be cancelled', async ({ page }) => {
  await open(page, second, 'many-proofs')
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
  await expect(menu.getByTestId('current-hub')).toHaveText(main.url)

  await menu.getByLabel('Hub URL').fill('http://localhost:8799')
  await menu.getByRole('button', { name: 'Connect' }).click()
  await expect(menu.getByTestId('current-hub')).toHaveText('http://localhost:8799')
  await closeHubMenu(page)
  await expect(page.getByRole('main')).toContainText(
    'http://localhost:8799 is unreachable, or not a hub that serves this explorer (CORS).'
  )
  menu = await openHubMenu(page)
  await menu.getByRole('button', { name: 'Reset to default' }).click()
  await expect(menu.getByTestId('current-hub')).toHaveText(main.url)
})

test('a malformed list is rejected and the lists stay per hub', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(main))
  await pasteTrustedList(page, mockTrustedList(main))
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

  // The second hub has its own anchor: the operator's list, never the test hub's.
  await switchHub(page, hub(second))
  menu = await openHubMenu(page)
  await expect(menu.getByTestId('trust-summary')).toHaveAttribute('data-trust-source', 'config')
  await expect(menu.getByTestId('trust-sha256')).not.toHaveText(sha!)
})

test('ballot statuses and a superseded receipt', async ({ page }) => {
  const e = mockElection(second, 'main')
  await page.goto('/')
  await switchHub(page, hub(second))
  await pasteTrustedList(page, mockTrustedList(second))
  for (const [digest, status] of [
    [e.quarantined[0], 'quarantined'],
    [e.rejected[0].pkgDigest, 'rejected'],
    [pkgDigestAt(e, [1, 0]), 'logged'],
  ] as const) {
    await page.goto(`/elections/${e.electionId}/ballots/${digest}`)
    await expect(page.getByTestId('ballot-status')).toHaveAttribute('data-status', status)
  }
  await expect(page.getByTestId('ballot-status')).toContainText('Excluded')

  await page.goto('/verify')
  await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(e, [0, 2])))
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
  const e = mockElection(second, 'main')
  await page.goto('/')
  await switchHub(page, hub(second))
  await pasteTrustedList(page, mockTrustedList(second))
  await page.goto('/verify')
  await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(e, [0, 0], otherParamsHexOf(e))))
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
  const e = mockElection(second, 'main')
  await page.goto('/')
  await switchHub(page, hub(second))
  await useNoList(page)
  await page.goto('/verify')
  await page.getByLabel('Verification code or receipt').fill(JSON.stringify(mockReceipt(e, [1, 1])))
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
  // The test hub opens first, with the operator's list selected.
  const workers: string[] = []
  page.on('worker', (w) => workers.push(w.url()))
  await page.goto('/elections')
  await expect(page.getByRole('table', { name: 'Elections' }).getByRole('link').first()).toBeVisible()
  await page.goto('/')
  await expect(page.getByRole('main')).toContainText('Elections')
  expect(workers).toEqual([])
  await page.goto(`/elections/${mockElection(main, 'main').electionId}`)
  await expect(page.getByTestId('trust-summary')).toHaveAttribute('data-trust-status', 'ready')
  expect(workers.length).toBeGreaterThan(0)
})
