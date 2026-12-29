import { expect, type APIRequestContext, type Page } from '@playwright/test'
import { HUB, MOCK, type HubUnderTest } from './env'

const ID = /[0-9a-f]{64}/

/** The hub menu's popover. It stays mounted once opened, so everything in it is looked up here. */
export const hubMenu = (page: Page) => page.getByRole('dialog').filter({ has: page.getByLabel('Hub URL') })

/**
 * Waits until the menu has stopped moving. A click on an element that still moves is retried by
 * Playwright with a forced page scroll, which displaces the popover under the pointer mid-click.
 */
const menuAtRest = async (page: Page) => {
  const menu = hubMenu(page)
  await expect(menu).toHaveAttribute('data-state', 'open')
  await menu.evaluate((el) =>
    Promise.all(
      el
        .getAnimations({ subtree: true })
        .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
        .map((a) => a.finished.catch(() => undefined))
    )
  )
}

/** The trust summary once the current hub's anchor is resolved; its buttons move until then. */
const settledTrust = async (page: Page) => {
  const summary = hubMenu(page).getByTestId('trust-summary')
  await expect(summary).not.toHaveAttribute('data-trust-status', 'loading')
  await menuAtRest(page)
  return summary
}

export const openHubMenu = async (page: Page) => {
  const menu = hubMenu(page)
  if (!(await menu.isVisible())) await page.getByRole('button', { name: /Hub settings/ }).click()
  await expect(menu.getByLabel('Hub URL')).toBeVisible()
  await menuAtRest(page)
  return menu
}

export const closeHubMenu = async (page: Page) => {
  await page.keyboard.press('Escape')
  await expect(hubMenu(page)).toBeHidden()
}

/** Points the explorer at a hub through the UI, as a reader would. */
export const switchHub = async (page: Page, hub: HubUnderTest) => {
  const menu = await openHubMenu(page)
  if ((await menu.getByTestId('current-hub').textContent()) !== hub.url) {
    await menu.getByLabel('Hub URL').fill(hub.url)
    await menu.getByRole('button', { name: 'Connect' }).click()
  }
  await expect(menu.getByTestId('current-hub')).toHaveText(hub.url)
  // The new hub's anchor, not one still loading: what follows reads or changes it.
  await settledTrust(page)
  await closeHubMenu(page)
}

/** The hub's trusted list, fetched outside the explorer's own code paths. */
export const trustedListText = async (page: Page, request: APIRequestContext, hub: HubUnderTest): Promise<string> => {
  if (!hub.trustedListUrl) throw new Error(`no trusted list URL for the ${hub.name} hub`)
  // The mock hubs exist only inside the page, where `fetch` is stubbed.
  if (MOCK) return page.evaluate((url) => fetch(url).then((r) => r.text()), hub.trustedListUrl)
  const response = await request.get(hub.trustedListUrl)
  expect(response.ok()).toBe(true)
  return response.text()
}

/** Pastes a trusted list for the current hub in the hub menu. */
export const pasteTrustedList = async (page: Page, text: string) => {
  const menu = await openHubMenu(page)
  await settledTrust(page)
  const field = menu.getByLabel('Trusted wardens list', { exact: true })
  // Retried: the menu's content can still shift under the pointer while hub data arrives.
  await expect(async () => {
    if (!(await field.isVisible())) await menu.getByRole('button', { name: 'Paste a list' }).click()
    await expect(field).toBeVisible({ timeout: 1_000 })
  }).toPass()
  await field.fill(text)
  await menu.getByRole('button', { name: 'Save list' }).click()
  await expect(menu.getByTestId('trust-summary')).toHaveAttribute('data-trust-source', 'user')
  await closeHubMenu(page)
}

/** Selects "no list" for the current hub, the precondition of a self-consistency check. */
export const useNoList = async (page: Page) => {
  // Retried: a click lost to a moving menu leaves the selection as it was, or closes the menu.
  await expect(async () => {
    const menu = await openHubMenu(page)
    const summary = await settledTrust(page)
    if ((await summary.getAttribute('data-trust-source')) !== 'none') {
      await menu.getByRole('button', { name: 'Use no list' }).click({ timeout: 2_000 })
    }
    await expect(summary).toHaveAttribute('data-trust-source', 'none', { timeout: 1_000 })
  }).toPass({ timeout: MOCK ? 15_000 : 60_000 })
  await closeHubMenu(page)
}

/** Opens the newest election in a state from the list and returns its id. */
export const openElection = async (page: Page, state = 'finished'): Promise<string> => {
  await page.goto(`/elections?state=${state}`)
  const first = page.getByRole('table', { name: 'Elections' }).getByRole('link').first()
  await expect(first).toBeVisible()
  await first.click()
  await expect(page).toHaveURL(/\/elections\/[0-9a-f]{64}$/)
  await expect(page.getByTestId('election-title')).toBeVisible()
  return ID.exec(page.url())![0]
}

/** Opens the hub's election without a description (the SDK e2e's census one), or the newest finished one. */
export const openCensusElection = async (page: Page): Promise<string> => {
  if (!HUB.electionId) return openElection(page)
  await page.goto(`/elections/${HUB.electionId}`)
  await expect(page.getByTestId('election-title')).toBeVisible()
  return HUB.electionId
}

/** Reopens the election page with the automatic check off, as the hub alone reports it. */
export const withoutAutoCheck = async (page: Page) => {
  await page.goto(`${page.url().split('?')[0]}?check=manual`)
  await expect(page.getByTestId('election-title')).toBeVisible()
}

/** Opens one of the election page's tabs. */
export const openTab = async (page: Page, name: 'Results' | 'Participation' | 'Committee' | 'Log' | 'Technical') => {
  const tab = page.getByTestId('election-tabs').getByRole('tab', { name, exact: true })
  await tab.click()
  await expect(tab).toHaveAttribute('aria-selected', 'true')
}
/** Runs the whole-election check on the election page and waits for its report. */
export const runVerification = async (page: Page, button: RegExp = /Verify this election|Verify again/) => {
  await page.getByRole('button', { name: button }).click()
  await expect(page.getByTestId('verification-report')).toBeVisible({ timeout: MOCK ? 15_000 : 150_000 })
  return page.getByTestId('verdict-badge')
}

/** The tally values inside a region, as exact strings. */
export const tallyIn = async (page: Page, label: string) => {
  const values = page.getByLabel(label).getByTestId('tally-value')
  await expect(values.first()).toBeVisible()
  return values.evaluateAll((nodes) => nodes.map((n) => (n as HTMLElement).dataset.value))
}

/**
 * A tally as shown under `label`: decoded into ballot fields, with the packed lanes in a
 * collapsed detail. `authenticated` is whether a check, not the hub, vouches for it.
 */
export const decodedTallyIn = async (page: Page, label: string, lanesLabel: string) => {
  const box = page.getByTestId('tally-decoded').filter({ has: page.getByLabel(label) })
  await expect(box).toBeVisible()
  await expect(box.getByLabel(label)).toHaveAttribute('data-tally-unit', 'field')
  const fields = await tallyIn(page, label)
  await box.getByRole('button', { name: /^Packed lanes/ }).click()
  await expect(box.getByLabel(lanesLabel)).toHaveAttribute('data-tally-unit', 'lane')
  const lanes = await tallyIn(page, lanesLabel)
  return { fields, lanes, authenticated: (await box.getAttribute('data-authenticated')) === 'true' }
}

/** The links to the batches listed on an election page, once the table has loaded. */
export const batchLinks = async (page: Page) => {
  await openTab(page, 'Log')
  const links = page.getByRole('table', { name: 'Batches' }).getByRole('link')
  await expect(links.first()).toBeVisible()
  return links
}

/** Ticks or unticks the proof option. The input is visually hidden, so the label is clicked. */
export const toggleProofs = (page: Page) => page.locator('label').filter({ hasText: 'Check every ballot proof' }).click()
