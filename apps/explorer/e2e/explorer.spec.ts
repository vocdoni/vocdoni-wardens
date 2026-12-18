/**
 * The explorer end to end (spec AC9). Written against the real API and verifier; with E2E_MOCK=1
 * the same tests run against the mock hubs and the scripted verifier.
 */
import { expect, test } from '@playwright/test'
import { HUBS, MOCK, STOCK, VERIFIED, verifiedReceipt } from './env'
import {
  batchLinks,
  closeHubMenu,
  decodedTallyIn,
  openElection,
  openHubMenu,
  openTab,
  pasteTrustedList,
  runVerification,
  withoutAutoCheck,
  switchHub,
  tallyIn,
  toggleProofs,
  trustedListText,
  useNoList,
} from './helpers'

const SELF_CONSISTENCY = "Consistent with this hub's own warden list (not an independent check)"

test.use({ viewport: { width: 1440, height: 900 } })

test.describe('browsing', () => {
  for (const hub of HUBS) {
    test(`dashboard of the ${hub.name} hub`, async ({ page }) => {
      await page.goto('/')
      await switchHub(page, hub)
      await expect(page.getByLabel('Hub figures')).toContainText('Elections')
      await expect(page.getByLabel('Hub figures')).toContainText(/\d+ online of \d+/)
      await expect(page.getByText(hub.verified ? 'Verified mode' : 'Stock', { exact: true }).first()).toBeVisible()
      await expect(page.getByRole('table', { name: 'Elections' }).getByRole('link').first()).toBeVisible()
      await expect(page.getByRole('list', { name: 'Wardens' }).getByRole('listitem').first()).toBeVisible()
      await expect(page.getByText('reported by the hub').first()).toBeVisible()
    })
  }

  test('hub switching changes the data, survives a reload, and ignores the page address', async ({ page }) => {
    await page.goto('/')
    await switchHub(page, STOCK)
    await expect(page.getByText('Stock', { exact: true }).first()).toBeVisible()
    await switchHub(page, VERIFIED)
    await expect(page.getByText('Verified mode', { exact: true }).first()).toBeVisible()

    await page.goto(`/?hub=${encodeURIComponent(STOCK.url)}&HUB_URL=${encodeURIComponent(STOCK.url)}`)
    await expect((await openHubMenu(page)).getByTestId('current-hub')).toHaveText(VERIFIED.url)
    await closeHubMenu(page)
  })

  test('election list filters by state and opens an election with params, committee and batches', async ({ page }) => {
    await page.goto('/elections')
    await switchHub(page, VERIFIED)
    await page.getByRole('group', { name: 'Filter by state' }).getByRole('button', { name: /^Finished/ }).click()
    await expect(page).toHaveURL(/state=finished/)
    const rows = page.getByRole('table', { name: 'Elections' }).getByRole('row')
    await expect(rows.nth(1)).toContainText('Finished')

    const id = await openElection(page)
    await expect(page.locator(`[title="${id}"]`).first()).toBeVisible()
    await expect(page.getByText('Verified mode', { exact: true }).first()).toBeVisible()
    // Every step is done for a finished election, with or without the hub's times.
    await expect(page.getByTestId('election-timeline').locator('[data-status="done"]')).toHaveCount(5)
    await openTab(page, 'Committee')
    await expect(page.getByTestId('committee-grid-cell')).toHaveCount(3)
    await openTab(page, 'Log')
    await expect(page.getByRole('table', { name: 'Batches' }).getByRole('link').first()).toHaveText('Batch 0')
    await openTab(page, 'Technical')
    await expect(page).toHaveURL(/tab=technical/)
    await expect(page.getByText('Tally threshold (θ)')).toBeVisible()
    await expect(page.getByText(/Census of [\d,]+ voters/)).toBeVisible()
  })

  test('a batch lists its ballots, and a revote shows as superseded', async ({ page }) => {
    await page.goto('/')
    await switchHub(page, VERIFIED)
    const id = await openElection(page)
    const batches = await (await batchLinks(page)).count()
    expect(batches).toBeGreaterThan(0)

    let found = false
    for (let batchNo = 0; batchNo < batches && !found; batchNo++) {
      await page.goto(`/elections/${id}/batches/${batchNo}`)
      await expect(page.getByRole('heading', { name: `Batch ${batchNo}` })).toBeVisible()
      await expect(page.getByTestId('ballot-row').first()).toBeVisible()
      await expect(page.getByText('Signers')).toBeVisible()
      const superseded = page.locator('[data-testid="ballot-row"][data-superseded="true"]')
      if ((await superseded.count()) > 0) {
        await expect(superseded.first()).toContainText('Superseded')
        await superseded.first().getByRole('link').click()
        found = true
      }
    }
    expect(found, 'the demo election has one revote, so one logged ballot is superseded').toBe(true)

    await expect(page).toHaveURL(/\/ballots\/[0-9a-f]{64}$/)
    const replaced = VERIFIED.revote?.first
    if (replaced) await expect(page).toHaveURL(new RegExp(`/elections/${id}/ballots/${replaced}$`))
    await expect(page.getByTestId('ballot-status')).toHaveAttribute('data-status', 'logged')
    await expect(page.getByTestId('ballot-status')).toContainText('Superseded')
    await expect(page.getByTestId('ballot-fate')).toContainText('the same voter cast a later ballot')
    await expect(page.getByText('Reported by the hub').first()).toBeVisible()
  })

  for (const hub of HUBS) {
    test(`result of the ${hub.name} hub's finished election`, async ({ page }) => {
      await page.goto('/')
      await switchHub(page, hub)
      const id = await openElection(page)
      if (hub.electionId) expect(id).toBe(hub.electionId)
      // The hub's own word is what this test reads: the page would otherwise check a small election unasked.
      await withoutAutoCheck(page)
      const tally = await tallyIn(page, 'Tally reported by the hub')
      expect(tally.length).toBeGreaterThan(0)
      for (const value of tally) expect(value).toMatch(/^(0|[1-9][0-9]*)$/)
      await expect(page.getByTestId('result-block')).toHaveCount(1)
      const partials = page.getByRole('table', { name: 'Partial sums per warden' })
      if (!hub.verified) {
        if (hub.tally) expect(tally).toEqual(hub.tally)
        await expect(page.getByTestId('tally-decoded')).toHaveCount(0)
        await expect(page.getByTestId('result-block')).toContainText('Ballots are not proven valid in this election')
        await openTab(page, 'Technical')
        await expect(partials.getByRole('row').nth(1)).toBeVisible()
        await expect(page.getByText('Maximum value per field')).toBeVisible()
        return
      }
      await expect(page.getByTestId('result-block')).not.toContainText('Ballots are not proven valid')

      // A verified election's tally is shown in its ballot fields, decoded from the packed lanes
      // with the hub's policy, and named as the hub's word (ruling R38).
      const shown = await decodedTallyIn(page, 'Tally reported by the hub', 'Packed lanes reported by the hub')
      expect(shown.fields).toEqual(tally)
      expect(shown.authenticated).toBe(false)
      if (hub.tally) expect(shown.lanes).toEqual(hub.tally)
      if (hub.fieldTally) expect(shown.fields).toEqual(hub.fieldTally)
      await expect(page.getByText(/Decoded from the packed lanes with the policy this hub serves/)).toBeVisible()
      await openTab(page, 'Technical')
      await expect(partials).toContainText('Sums per packed lane')

      // The parameters show the ballot of the policy, and the signed numbers as its packing.
      const mode = page.getByTestId('ballot-mode')
      await expect(mode.getByTestId('ballot-fields')).toHaveText(String(shown.fields.length))
      await expect(mode.getByTestId('packed-lanes')).toHaveText(String(shown.lanes.length))
      await expect(mode).toContainText('Value per field')
      await expect(mode).toContainText('Lane maximum')
      await expect(mode.getByRole('list', { name: 'Ballot rules' }).getByRole('listitem').first()).toBeVisible()
      await expect(page.getByText('Maximum value per field')).toHaveCount(0)
    })
  }

  test('search finds an election and a ballot, and explains what it cannot look up', async ({ page }) => {
    await page.goto('/')
    await switchHub(page, VERIFIED)
    const id = await openElection(page)
    await (await batchLinks(page)).first().click()
    const digest = await page.getByTestId('ballot-row').first().getByRole('link').getAttribute('href')
    const pkgDigest = digest!.split('/').pop()!

    await page.getByRole('searchbox', { name: 'Search this hub' }).fill(id)
    await page.getByRole('searchbox', { name: 'Search this hub' }).press('Enter')
    await expect(page).toHaveURL(/\/search\?q=/)
    const hit = page.getByTestId('search-hit')
    await expect(hit).toHaveCount(1)
    await expect(hit).toHaveAttribute('data-type', 'election')
    // The hit is named and dated, so a reader can tell it from another election of the same title.
    await expect(hit.getByTestId('election-tell')).toContainText(`id ${id.slice(0, 8)}`)
    await hit.getByTestId('hit-election').getByRole('link').click()
    await expect(page).toHaveURL(new RegExp(`/elections/${id}$`))

    await page.goto('/search')
    await page.getByLabel('Search query').fill(`${id}/${pkgDigest}`)
    await page.getByRole('button', { name: 'Search' }).click()
    // The hub, and the mock with it, lists the election before the ballot.
    await expect(page.getByTestId('search-hit')).toHaveCount(2)
    await expect(page.getByTestId('search-hit').first()).toHaveAttribute('data-type', 'election')
    const ballotHit = page.locator('[data-testid="search-hit"][data-type="ballot"]')
    await expect(ballotHit).toHaveCount(1)
    await ballotHit.getByRole('link').first().click()
    await expect(page).toHaveURL(new RegExp(`/ballots/${pkgDigest}$`))

    await page.goto(`/search?q=${'0'.repeat(64)}`)
    await expect(page.getByText('Nothing on this hub matches')).toBeVisible()
    await page.goto('/search?q=who-voted-for-alice')
    await expect(page.getByText('That is not something this hub can look up')).toBeVisible()
  })

  test('not found: unknown pages, elections and ballots', async ({ page }) => {
    await page.goto('/')
    await switchHub(page, STOCK)
    await page.goto('/no/such/page')
    await expect(page.getByText('Page not found')).toBeVisible()
    await page.goto(`/elections/${'0'.repeat(64)}`)
    await expect(page.getByText('No such election on this hub')).toBeVisible()
    await page.goto('/elections/not-an-id')
    await expect(page.getByText('No such election on this hub')).toBeVisible()

    const id = await openElection(page)
    await page.goto(`/elections/${id}/ballots/${'0'.repeat(64)}`)
    await expect(page.getByTestId('ballot-status')).toHaveAttribute('data-status', 'unknown')
    await page.goto(`/elections/${id}/batches/999999`)
    await expect(page.getByText('No such batch')).toBeVisible()
  })
})

test.describe('verification', () => {
  for (const hub of HUBS) {
    test(`trust-list setup and in-browser verification of the ${hub.name} hub reach "verified"`, async ({ page, request }) => {
      test.skip(!hub.trustedListUrl, `set ${hub.name.toUpperCase()}_TRUSTED_URL`)
      await page.goto('/')
      await switchHub(page, hub)
      const list = await trustedListText(page, request, hub)
      await pasteTrustedList(page, list)
      await openElection(page)
      await withoutAutoCheck(page)

      // The source and SHA-256 of the list are on screen before the run.
      await expect(page.getByRole('main').getByTestId('trust-summary')).toHaveAttribute('data-trust-source', 'user')
      const sha = await page.getByRole('main').getByTestId('trust-sha256').textContent()
      expect(sha).toMatch(/^[0-9a-f]{64}$/)
      await expect(page.getByTestId('verification-plan')).toContainText(/The check reads \d+ sealed ballots?/)

      const reported = await tallyIn(page, 'Tally reported by the hub')
      await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'none')
      const badge = await runVerification(page)
      await expect(badge).toHaveText('The count is correct')
      await expect(page.getByTestId('verification-report')).toHaveAttribute('data-verdict', 'verified')
      // The check marks the one result block: it never draws the totals a second time.
      await expect(page.getByTestId('result-block')).toHaveCount(1)
      await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'checked')
      await expect(page.getByTestId('result-mark')).toContainText(
        'checked by your browser: these totals are the sum of the counted ballots'
      )
      await expect(page.getByTestId('check-match')).toContainText('matches the published results')
      await expect(page.getByLabel('Tally reported by the hub')).toHaveCount(0)
      const checked = await tallyIn(page, 'Tally computed by the check')
      expect(checked).toEqual(reported)
      if (hub.verified) {
        // The check's tally is decoded with the policy bound to the params it authenticated.
        const proven = await decodedTallyIn(page, 'Tally computed by the check', 'Packed lanes computed by the check')
        expect(proven.authenticated).toBe(true)
        expect(proven.fields).toEqual(checked)
        if (hub.tally) expect(proven.lanes).toEqual(hub.tally)
        if (hub.fieldTally) expect(checked).toEqual(hub.fieldTally)
      } else if (hub.tally) expect(checked).toEqual(hub.tally)
      await expect(page.getByTestId('check-match')).toHaveAttribute('data-match', 'true')
      await expect(page.getByTestId('verification-report')).toContainText(
        hub.verified ? 'ballot validity rests on the wardens' : 'Not covered: whether each ballot followed the ballot rules'
      )

      // A verdict belongs to its run: another trust anchor, or another hub, removes it.
      await useNoList(page)
      await expect(page.getByTestId('verification-report')).toHaveCount(0)
      await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'none')
      await expect(page.getByRole('button', { name: 'Run a self-consistency check' })).toBeVisible()
    })
  }

  test('the proof option belongs to the question: ticking it clears the verdict, and proofs verify', async ({ page, request }) => {
    test.skip(!VERIFIED.trustedListUrl, 'set VERIFIED_TRUSTED_URL')
    await page.goto('/')
    await switchHub(page, VERIFIED)
    await pasteTrustedList(page, await trustedListText(page, request, VERIFIED))
    await openElection(page)
    await expect(await runVerification(page)).toHaveText('The count is correct')

    await toggleProofs(page)
    await expect(page.getByTestId('verification-report')).toHaveCount(0)
    await expect(await runVerification(page)).toHaveText('The count is correct')
    await expect(page.getByTestId('verification-report')).toContainText('Whole election, every ballot proof')

    // Leaving for the other hub and coming back does not bring the verdict back.
    await switchHub(page, STOCK)
    await expect(page.getByTestId('verification-report')).toHaveCount(0)
  })

  test('without a trusted list, a pass is only a self-consistency label in the warning colour', async ({ page }) => {
    await page.goto('/')
    await switchHub(page, STOCK)
    await useNoList(page)
    await openElection(page)
    await expect(page.getByText('No trusted wardens list for this hub')).toBeVisible()
    await expect(page.getByRole('button', { name: /Verify this election/ })).toHaveCount(0)

    const badge = await runVerification(page, /Run a self-consistency check/)
    await expect(badge).toHaveText(SELF_CONSISTENCY)
    await expect(badge).toHaveAttribute('data-tone', 'orange')
    await expect(badge).toHaveAttribute('data-self-consistency', 'true')
    await expect(badge).not.toContainText(/verified/i)
    // The result block's mark is neutral and never says "verified" or "checked by your browser".
    const mark = page.getByTestId('result-mark')
    await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'self')
    await expect(mark).toContainText("consistent with this hub's own data, not independently checked")
    await expect(mark).not.toContainText(/verified|checked by your browser/i)
    await expect(page.getByTestId('result-block')).toHaveCount(1)
    await expect(page.getByTestId('verification-report')).toContainText("the hub's own warden list")
  })

  test('the operator-supplied list is labelled as such and verifies', async ({ page }) => {
    await page.goto('/')
    await switchHub(page, VERIFIED)
    const menu = await openHubMenu(page)
    const summary = menu.getByTestId('trust-summary')
    await expect(summary).not.toHaveAttribute('data-trust-status', 'loading')
    const useConfig = menu.getByRole('button', { name: 'Use the operator’s list' })
    if ((await summary.getAttribute('data-trust-source')) !== 'config') {
      test.skip(!(await useConfig.isVisible()), 'this explorer presets no trusted list for the verified hub')
      await useConfig.click()
    }
    await expect(summary).toHaveAttribute('data-trust-source', 'config')
    await expect(summary).toContainText("supplied by this explorer's operator")
    await closeHubMenu(page)

    await openElection(page)
    await expect(await runVerification(page)).toHaveText('The count is correct')
    await expect(page.getByTestId('verification-report')).toContainText("the list supplied by this explorer's operator")
  })
})

test.describe('receipt check', () => {
  test('the receipt file runs the light check and shows the ballot as counted', async ({ page, request }) => {
    const receipt = verifiedReceipt()
    test.skip(!receipt || !VERIFIED.trustedListUrl, 'set VERIFIED_RECEIPT_FILE and VERIFIED_TRUSTED_URL')
    const { electionId, pkgDigest } = JSON.parse(receipt!) as { electionId: string; pkgDigest: string }
    await page.goto('/')
    await switchHub(page, VERIFIED)
    await pasteTrustedList(page, await trustedListText(page, request, VERIFIED))

    await page.goto('/verify')
    await expect(page.getByText(/sees which ballot is looked up/)).toBeVisible()
    await page.getByLabel('Verification code or receipt').fill(receipt!)
    await page.getByRole('button', { name: 'Check this code' }).click()
    // The ids travel in the fragment only.
    await expect(page).toHaveURL(new RegExp(`/verify#${electionId}/${pkgDigest}$`, 'i'))
    await expect(page.getByTestId('hub-receipt-status')).toHaveAttribute('data-status', 'logged')
    await expect(page.getByText('Reported by the hub').first()).toBeVisible()

    await page.getByRole('button', { name: 'Run the light check' }).click()
    await expect(page.getByTestId('verification-report')).toHaveAttribute('data-verdict', 'verified')
    await expect(page.getByTestId('verdict-badge')).toHaveText('The signed list of counted ballots is genuine')
    await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', 'true')
    await expect(page.getByTestId('verification-report')).toContainText('Light receipt check')
    await expect(page.getByLabel('What this check covers')).toContainText('cannot tell why a ballot is not counted')
    await expect(page.getByLabel('Limits of this check, in protocol terms')).toContainText('fewer than r dishonest wardens')

    await page.getByRole('button', { name: 'Run the full check' }).click()
    await expect(page.getByTestId('verification-report')).toContainText('Whole election', { timeout: 150_000 })
    await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', 'true')
  })

  test('a digest alone gives the hub’s report and the full check, not the light one', async ({ page, request }) => {
    test.skip(!STOCK.trustedListUrl, 'set STOCK_TRUSTED_URL')
    await page.goto('/')
    await switchHub(page, STOCK)
    await pasteTrustedList(page, await trustedListText(page, request, STOCK))
    const id = await openElection(page)
    await (await batchLinks(page)).first().click()
    await page.getByTestId('ballot-row').first().getByRole('link').click()
    await page.getByRole('link', { name: 'Check this receipt' }).click()

    await expect(page).toHaveURL(new RegExp(`/verify#${id}/[0-9a-f]{64}$`))
    await expect(page.getByLabel('Verification code or receipt')).toHaveValue(new RegExp(`^${id}/`))
    await expect(page.getByTestId('hub-receipt-status')).toHaveAttribute('data-status', 'logged')
    // The journey names the three steps in words: sent, logged in a batch, counted.
    const steps = page.getByTestId('vote-journey-step')
    await expect(steps).toHaveCount(3)
    await expect(steps.nth(0)).toContainText('Sent')
    await expect(steps.nth(1)).toContainText(/Stored by the wardens and logged.*in batch \d+/)
    await expect(steps.nth(2)).toContainText(/ounted/)
    // A stock election has one check, so the light one is not offered at all.
    await expect(page.getByTestId('light-check')).toHaveCount(0)
    await expect(page.getByTestId('full-check')).toContainText('Recount the whole election')

    await page.getByRole('button', { name: 'Run the full check' }).click()
    await expect(page.getByTestId('verification-report')).toHaveAttribute('data-verdict', 'verified', {
      timeout: MOCK ? 15_000 : 150_000,
    })
    await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', /true|false/)
  })
})
