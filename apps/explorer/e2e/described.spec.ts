/**
 * The elections the voting app's suite made (project "described"): titles in the lists, the
 * verification codes, the one result block, participation, the committee grid, the glossary, the
 * diagram and accessibility. docker/e2e.sh runs it after the voting app's suite.
 */
import { expect, test } from '@playwright/test'
import { expectAccessible } from './axe'
import { described, STOCK } from './env'
import { openTab } from './helpers'

test.use({ viewport: { width: 1440, height: 900 } })

const elections = described()
const ID = (e: { electionId: string }) => `/elections/${e.electionId}`

test('there is one described election per access mode', () => {
  expect(elections.map((e) => e.mode).sort()).toEqual(['email', 'links', 'open'])
})

for (const e of elections) {
  test.describe(`${e.mode} election`, () => {
    test('its title is in the lists and on its page', async ({ page }) => {
      await page.goto('/elections?state=finished')
      const row = page.getByTestId('election-row').filter({ has: page.locator(`[href$="${ID(e)}"]`) })
      await expect(row).toContainText(e.title)
      await page.goto('/')
      await expect(page.getByRole('table', { name: 'Elections' }).getByRole('link', { name: e.title })).toBeVisible()
      await page.goto(ID(e))
      await expect(page.getByTestId('election-title')).toHaveText(e.title)
      await expect(page.getByTestId('election-title')).toHaveAttribute('data-titled', 'true')
      await expect(page.getByTestId('election-description')).toContainText('Written by the end-to-end test.')
    })

    test('the final code is counted and the earlier one is replaced', async ({ page }) => {
      await page.goto(`/verify#${e.code}`)
      await expect(page.getByTestId('hub-receipt-status')).toBeVisible()
      await expect(page.getByTestId('receipt-election')).toContainText(e.title)
      await page.getByRole('button', { name: 'Run the full check' }).click()
      await expect(page.getByTestId('verdict-badge')).toHaveText('The count is correct')
      await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', 'true')
      await expect(page.getByTestId('receipt-fate')).toContainText('Counted')

      await page.goto(`/verify#${e.replacedCode}`)
      await expect(page.getByTestId('hub-receipt-status')).toBeVisible()
      await expect(page.getByTestId('vote-journey-step').last()).toHaveAttribute('data-status', 'replaced')
      await page.getByRole('button', { name: 'Run the full check' }).click()
      const fate = page.getByTestId('receipt-fate')
      await expect(fate).toHaveAttribute('data-counted', 'false')
      await expect(fate).toHaveAttribute('data-replaced', 'true')
      await expect(fate).toContainText('Replaced by a newer vote from the same voter')
      await expect(fate.getByTestId('replaced-advice')).toBeVisible()
    })

    test('after the automatic check there is one result block, and participation is the API’s', async ({ page, request }) => {
      await page.goto(ID(e))
      await expect(page.getByTestId('result-block')).toHaveCount(1)
      await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'checked', { timeout: 150_000 })
      await expect(page.getByTestId('result-block')).toHaveCount(1)
      const api = (await (await request.get(`${STOCK.url}/explorer/v1/elections/${e.electionId}`)).json()) as { ballotCount: number; voterCount: number }
      expect([api.voterCount, api.ballotCount]).toEqual([e.voters, e.ballots])
      await openTab(page, 'Participation')
      const figure = (name: string) => page.getByTestId(`figure-${name}`).getByTestId('figure-value')
      await expect(figure('voters')).toHaveText(String(api.voterCount))
      await expect(figure('ballots')).toHaveText(String(api.ballotCount))
      await expect(figure('revotes')).toHaveText(String(api.ballotCount - api.voterCount))
    })

    test('a warden’s page opens from the committee grid', async ({ page }) => {
      await page.goto(ID(e))
      await openTab(page, 'Committee')
      const cell = page.getByTestId('committee-grid-cell').first()
      await expect(cell.getByTestId('warden-facts')).toBeVisible()
      const wardenId = await cell.getAttribute('data-warden')
      await cell.getByRole('link').click()
      await expect(page).toHaveURL(new RegExp(`/wardens/${wardenId}$`))
      await expect(page.getByTestId('warden-name')).toBeVisible()
    })

    test('every glossary term on the election page opens its help', async ({ page }) => {
      await page.goto(ID(e))
      await expect(page.getByTestId('election-title')).toBeVisible()
      for (const tab of ['Results', 'Participation', 'Committee', 'Log', 'Technical'] as const) {
        await openTab(page, tab)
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
  })
}

test('how it works draws the path of a vote', async ({ page }) => {
  await page.goto('/how-it-works')
  const diagram = page.getByTestId('how-it-works')
  await expect(diagram).toBeVisible()
  await expect(diagram.getByRole('img')).toHaveAttribute('aria-label', /\w+ \w+/)
  await expect(page.getByTestId('walk-step')).toHaveCount(6)
})

// Pages with data: the election after its check, and a verification code with its report.
test('no serious accessibility violation on the election and verify pages', async ({ page }) => {
  const e = elections[0]
  await page.goto(ID(e))
  await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'checked', { timeout: 150_000 })
  await expectAccessible(page, '/elections/:id')
  for (const tab of ['Participation', 'Committee', 'Log', 'Technical'] as const) {
    await openTab(page, tab)
    await expectAccessible(page, `/elections/:id ${tab}`)
  }
  await page.goto(`/verify#${e.code}`)
  await expect(page.getByTestId('hub-receipt-status')).toBeVisible()
  await page.getByRole('button', { name: 'Run the full check' }).click()
  await expect(page.getByTestId('verdict-badge')).toHaveText('The count is correct')
  await expectAccessible(page, '/verify')
})
