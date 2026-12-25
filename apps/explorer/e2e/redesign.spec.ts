/**
 * The redesigned pages on any hub: one result block, participation as the API has it, the warden
 * page, "how it works" and the glossary. With E2E_MOCK=1 the same tests run against the mock hubs.
 */
import { expect, test } from '@playwright/test'
import { HUB } from './env'
import { openElection, openTab, pasteTrustedList, runVerification, switchHub, trustedListText } from './helpers'

test.use({ viewport: { width: 1440, height: 900 } })

test('after a check there is exactly one result block, and the participation tab agrees with the API', async ({ page, request }) => {
  test.skip(!HUB.trustedListUrl, 'set TRUSTED_URL')
  await page.goto('/')
  await switchHub(page, HUB)
  await pasteTrustedList(page, await trustedListText(page, request, HUB))
  const id = await openElection(page)
  await expect(page.getByTestId('result-block')).toHaveCount(1)
  await expect(await runVerification(page)).toHaveText('The count is correct')
  await expect(page.getByTestId('result-block')).toHaveCount(1)
  await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'checked')
  // The hub's own numbers, read in the page: the mock hubs exist only there.
  const api = await page.evaluate(
    async ([hub, election]) => (await fetch(`${hub}/explorer/v1/elections/${election}`)).json() as Promise<{ ballotCount: number; voterCount: number }>,
    [HUB.url, id]
  )
  await openTab(page, 'Participation')
  await expect(page).toHaveURL(/tab=participation/)
  const figure = (name: string) => page.getByTestId(`figure-${name}`).getByTestId('figure-value')
  await expect(figure('voters')).toHaveText(api.voterCount.toLocaleString('en-US'))
  await expect(figure('ballots')).toHaveText(api.ballotCount.toLocaleString('en-US'))
  await expect(figure('revotes')).toHaveText(String(api.ballotCount - api.voterCount))
  await expect(page.getByTestId('turnout')).toBeVisible()
})

test('a warden’s page opens from the committee grid', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, HUB)
  await openElection(page)
  await openTab(page, 'Committee')
  const cell = page.getByTestId('committee-grid-cell').first()
  await expect(cell.getByTestId('warden-facts')).toBeVisible()
  const wardenId = await cell.getAttribute('data-warden')
  await cell.getByRole('link').click()
  await expect(page).toHaveURL(new RegExp(`/wardens/${wardenId}$`))
  await expect(page.getByTestId('warden-name')).toBeVisible()
  await expect(page.getByTestId('warden-connected')).toContainText(/Online|Offline/)
  await expect(page.getByRole('heading', { name: 'Elections it guards' })).toBeVisible()
})

test('how it works shows the diagram, the walk through an election and the four ballot layouts', async ({ page }) => {
  await page.goto('/')
  await page.getByTestId('how-entry').getByRole('link', { name: /See how it works/ }).click()
  await expect(page).toHaveURL(/\/how-it-works$/)
  await expect(page.getByTestId('how-it-works')).toBeVisible()
  await expect(page.getByTestId('walk-step')).toHaveCount(6)
  await expect(page.getByTestId('can-prove')).toBeVisible()
  await expect(page.getByTestId('cannot-prove')).toContainText('How anyone voted')
  const layouts = page.getByTestId('layouts-table')
  await expect(layouts.getByRole('row')).toHaveCount(5)
  await expect(layouts).toContainText('Not an instant-runoff or a Condorcet result')
  await expect(layouts).toContainText('never a count of “no” votes')
  // The page's own text, outside the shared glossary.
  const own = await page.getByRole('main').evaluate((main) => {
    const copy = main.cloneNode(true) as HTMLElement
    copy.querySelector('[data-testid="glossary-list"]')?.remove()
    return copy.textContent ?? ''
  })
  expect(own).not.toMatch(/stock|not proven/i)
  await expect(page.getByTestId('glossary-list').locator('[data-glossary-entry]').first()).toBeVisible()
})

test('every glossary term on the election page opens its help', async ({ page }) => {
  test.slow() // every term of every page, one by one
  await page.goto('/')
  await switchHub(page, HUB)
  await openElection(page)
  for (const tab of ['Results', 'Participation', 'Committee', 'Log', 'Technical'] as const) {
    await openTab(page, tab)
    if (tab === 'Results') {
      // The browser's own count replaces this line, and any help open in it, when it is done.
      await expect(page.getByTestId('result-mark')).toBeVisible()
    }
    const terms = page.getByRole('main').locator('[data-glossary]:visible')
    await expect(terms.first()).toBeVisible()
    for (let i = 0; i < (await terms.count()); i++) {
      await terms.nth(i).click()
      const help = page.getByTestId('glossary-popover').filter({ visible: true })
      await expect(help).toHaveCount(1)
      await expect(help).toContainText(/\w+ \w+/)
      await page.keyboard.press('Escape')
      await expect(help).toHaveCount(0)
    }
  }
})
