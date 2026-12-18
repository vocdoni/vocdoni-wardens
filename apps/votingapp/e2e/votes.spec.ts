/**
 * Each way to let people vote, on the docker test network: write the vote, hand out the links,
 * vote, change a vote, close, and read the result the page checks by itself.
 */
import { expect, test } from '@playwright/test'
import { expectAccessible } from './axe'
import { EXPLORER_URL, STOCK_HUB_URL } from './env'
import {
  closeAndWait,
  createVote,
  expectChecked,
  mailLinks,
  record,
  revote,
  uniqueTitle,
  vote,
  voteAndComeBack,
  voterLinks,
  voterPage,
  type Mode,
  type Pick,
} from './helpers'

// The first voter picks Red, then changes to Green; the second picks Red: Red 1, Green 1.
const FIRST: Pick = { single: 0, ranking: [0, 1, 2] }
const CHANGED: Pick = { single: 1, ranking: [2, 1, 0] }
const SECOND: Pick = { single: 0, ranking: [1, 0, 2] }

test('the organizer sees the three ways to let people vote and their warnings', async ({ page }) => {
  await page.goto('/new')
  for (const mode of ['links', 'email', 'open'] as const) {
    await page.getByTestId(`access-${mode}`).getByRole('radio').click()
    await expect(page.getByTestId('access-plain')).toBeVisible()
    await expect(page.getByTestId('access-warning')).toHaveCount(1)
  }
  await expectAccessible(page, '/new')
})

test('a voter who comes back while the ballot is queued sees it stored', async ({ page, browser }) => {
  await createVote(page, 'links', uniqueTitle('links'), { voters: 1 })
  const [link] = await voterLinks(page)
  const voter = await voterPage(browser)
  const { before, code } = await voteAndComeBack(voter, link, FIRST)
  // Queued unless the wardens stored it before the page could be left.
  expect(['queued', 'stored']).toContain(before)
  expect(code.length).toBeGreaterThan(40)
})

for (const mode of ['links', 'email', 'open'] as Mode[]) {
  test(`${mode}: create, vote, change a vote, close, read the checked result`, async ({ page, browser, request }) => {
    const title = uniqueTitle(mode)
    const emails = [`ana-${Date.now()}@example.org`, `li-${Date.now()}@example.org`]
    const electionId = await createVote(page, mode, title, { voters: 2, emails, max: 10 })
    await expect(page.getByRole('heading', { name: title })).toBeVisible()

    // What the voters get: a link each, mailed by the gate, or one open link.
    let links: string[]
    if (mode === 'links') {
      links = await voterLinks(page)
      expect(links).toHaveLength(2)
    } else if (mode === 'email') {
      const send = page.getByTestId('send-invitations')
      await expect(send).toBeEnabled({ timeout: 180_000 })
      await send.click()
      await expect(page.getByTestId('voter-row')).toHaveCount(2)
      for (const row of await page.getByTestId('voter-row').all()) await expect(row).toHaveAttribute('data-mail', 'sent', { timeout: 180_000 })
      links = await mailLinks(electionId, emails)
    } else {
      const open = await page.getByTestId('open-link').getAttribute('data-value')
      expect(open).toMatch(new RegExp(`/vote/${electionId}`))
      links = [open as string, open as string]
    }

    const first = await voterPage(browser)
    const firstCode = await vote(first, links[0], FIRST, mode === 'links' ? '/vote' : undefined)
    if (mode === 'open') await expect(first.getByTestId('private-link')).toBeVisible()
    if (mode === 'links') await expectAccessible(first, '/vote (sent)')
    const secondPage = await voterPage(browser)
    await vote(secondPage, links[1], SECOND)
    if (mode === 'links') {
      // Voter 2's link opened in voter 1's page: voter 2's empty ballot, and no key left in the address.
      await first.goto(links[1])
      await expect(first.getByTestId('ballot')).toBeVisible()
      await expect(first.getByTestId('voted')).toHaveCount(0)
      await expect(first.getByTestId('change-note')).toHaveCount(0)
      expect(first.url()).not.toContain('#')
      await first.goto(links[0])
      await expect(first.getByTestId('voted')).toBeVisible()
      await expect(first.getByTestId('verification-code')).toHaveText(firstCode)
    }
    const finalCode = await revote(first, CHANGED)
    expect(finalCode).not.toBe(firstCode)

    // The organizer's page counts voters and changed votes; the hub agrees.
    await page.goto(`/manage/${electionId}`)
    await expect(page.getByTestId('voted-count')).toContainText('2')
    await expect(page.getByTestId('revote-count')).toHaveText('1')
    if (mode === 'links') await expectAccessible(page, '/manage')
    const hub = (await (await request.get(`${STOCK_HUB_URL}/explorer/v1/elections/${electionId}`)).json()) as { voterCount: number; ballotCount: number }
    expect([hub.voterCount, hub.ballotCount]).toEqual([2, 3])

    await closeAndWait(page, electionId)
    await expectChecked(page, [1, 1, 0])
    if (mode === 'links') await expectAccessible(page, '/manage (result)')
    // A voter who comes back after the end reads the same result on the voter page.
    await secondPage.goto(links[1])
    await expectChecked(secondPage, [1, 1, 0])
    await expect(secondPage.getByRole('link', { name: /public explorer/ })).toHaveAttribute('href', new RegExp(`^${EXPLORER_URL}/elections/${electionId}`))

    record({ mode, electionId, code: finalCode, replacedCode: firstCode, title, voters: 2, ballots: 3 })
  })
}
