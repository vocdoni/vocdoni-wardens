/**
 * Each ballot layout and each way to let people vote, on the docker test network: write the vote,
 * hand out the links, vote with a ballot proven in the browser, change a vote, close, and read
 * the result the page checks by itself, ballot proofs included.
 */
import { expect, test } from '@playwright/test'
import { expectAccessible } from './axe'
import { EXPLORER_URL, HUB_URL, SCREENS_DIR } from './env'
import {
  answer,
  BALLOTS,
  closeAndWait,
  createVote,
  expectChecked,
  fillBallot,
  mailLinks,
  record,
  revote,
  sentCode,
  shot,
  uniqueTitle,
  vote,
  voteAndComeBack,
  voterLinks,
  voterPage,
  watchProving,
  type Expected,
  type Layout,
  type Mode,
  type Pick,
} from './helpers'

interface Plan {
  mode: Mode
  /** The first voter's ballot, the one that replaces it, and the second voter's. */
  first: Pick
  changed: Pick
  second: Pick
  expected: Expected
}

// Two voters each; the first changes the vote, so three ballots and two counted.
const PLANS: Record<Exclude<Layout, 'yesno'>, Plan> = {
  // Red, then the blank vote; Red. The blank vote has a line of its own and never leads.
  single: { mode: 'links', first: [0], changed: [3], second: [0], expected: { values: ['1 vote', '0 votes', '0 votes', '1 vote'], leader: 'Red' } },
  // Tea first, then Water, Coffee, Tea; Coffee, Tea, Water. Points: Tea 1, Coffee 3, Water 2.
  ranked: { mode: 'email', first: [0, 1, 2], changed: [2, 1, 0], second: [1, 0, 2], expected: { values: ['1 point', '3 points', '2 points'], leader: 'Coffee' } },
  // Monday, then Monday and Wednesday; the second voter selects none.
  multiple: { mode: 'open', first: [0], changed: [0, 2], second: [], expected: { values: ['1 vote', '0 votes', '1 vote'] } },
}

const hubCounts = async (request: { get: (url: string) => Promise<{ json: () => Promise<unknown> }> }, electionId: string) => {
  const hub = (await (await request.get(`${HUB_URL}/explorer/v1/elections/${electionId}`)).json()) as { voterCount: number; ballotCount: number }
  return [hub.voterCount, hub.ballotCount]
}

/** The steps the sending screen showed, and that the proof ran in the SDK's worker, off the page's thread. */
const expectProvenInWorker = async (watch: Awaited<ReturnType<typeof watchProving>>, needsPass: boolean) => {
  expect(await watch.phases()).toEqual([...(needsPass ? ['robot', 'pass'] : []), 'rules', 'proving', 'sending'])
  expect(watch.workers.some((url) => /worker[.-]browser/.test(url)), `an SDK worker among ${watch.workers.join(', ')}`).toBe(true)
  expect(watch.inline, 'the in-process WASM build is never loaded').toEqual([])
  // A loose guard on top of the two checks above: the page never froze for long while the ballot was built.
  const [proving, pause] = [await watch.provingMs(), await watch.longestPauseMs()]
  test.info().annotations.push({ type: 'proving', description: `sealed and proven in ${proving} ms; the page's longest pause was ${Math.round(pause)} ms` })
  expect(pause).toBeLessThan(2_000)
}

test('the editor offers the four layouts, one question per vote, and the three ways to let people vote', async ({ page }) => {
  await page.goto('/new')
  await expect(page.getByTestId('create')).toBeEnabled()
  await expect(page.getByTestId('one-question-hint')).toContainText('A vote asks one question')
  await expect(page.getByTestId('add-question')).toHaveCount(0)
  await expect(page.locator('body')).not.toContainText(/only runs verified elections|cannot create them/i)
  for (const layout of ['single', 'multiple', 'ranked', 'yesno'] as const) {
    await page.getByLabel('Title', { exact: true }).fill(BALLOTS[layout].question)
    await fillBallot(page, layout)
    if (layout === 'ranked') await expect(page.getByTestId('ranked-note')).toContainText('scored by points (a Borda count), not by a runoff')
    if (layout === 'yesno') await expect(page.getByTestId('yesno-note')).toContainText('cannot tell a “no” from a statement left blank')
    await expectAccessible(page, `/new (${layout})`)
    await shot(page, `editor-${layout}`)
  }
  for (const mode of ['links', 'email', 'open'] as const) {
    await page.getByTestId(`access-${mode}`).getByRole('radio').click()
    await expect(page.getByTestId('access-plain')).toBeVisible()
    await expect(page.getByTestId('access-warning')).toHaveCount(1)
  }
  await expectAccessible(page, '/new')
})

test('a voter who comes back while the ballot is queued sees it stored', async ({ page, browser }) => {
  await createVote(page, { mode: 'links', layout: 'single', title: uniqueTitle('single', 'links'), voters: 1 })
  const [link] = await voterLinks(page)
  const voter = await voterPage(browser)
  const { before, code } = await voteAndComeBack(voter, link, 'single', [0])
  // Queued unless the wardens stored it before the page could be left.
  expect(['queued', 'stored']).toContain(before)
  expect(code.length).toBeGreaterThan(40)
})

for (const [layout, plan] of Object.entries(PLANS) as [Exclude<Layout, 'yesno'>, Plan][]) {
  const { mode } = plan
  test(`${layout} by ${mode}: create, vote with a proof, change a vote, close, read the checked result`, async ({ page, browser, request }) => {
    const title = uniqueTitle(layout, mode)
    const emails = [`ana-${Date.now()}@example.org`, `li-${Date.now()}@example.org`]
    const electionId = await createVote(page, { mode, layout, title, voters: 2, emails, max: 10 })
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
    const watch = await watchProving(first)
    const firstCode = await vote(first, links[0], layout, plan.first, mode === 'links' ? '/vote' : undefined)
    await expectProvenInWorker(watch, mode === 'open')
    if (mode === 'open') await expect(first.getByTestId('private-link')).toBeVisible()
    if (mode === 'links') await expectAccessible(first, '/vote (sent)')
    const secondPage = await voterPage(browser)
    await vote(secondPage, links[1], layout, plan.second)
    if (plan.second.length === 0) await expect(secondPage.getByTestId('sent-choices')).toHaveText('No option selected')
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
    const finalCode = await revote(first, layout, plan.changed)
    expect(finalCode).not.toBe(firstCode)

    // The organizer's page counts voters and changed votes; the hub agrees.
    await page.goto(`/manage/${electionId}`)
    await expect(page.getByTestId('voted-count')).toContainText('2')
    await expect(page.getByTestId('revote-count')).toHaveText('1')
    if (mode === 'links') await expectAccessible(page, '/manage')
    expect(await hubCounts(request, electionId)).toEqual([2, 3])

    await closeAndWait(page, electionId)
    await expectChecked(page, layout, plan.expected)
    await expectAccessible(page, `/manage (${layout} result)`)
    await shot(page, `results-${layout}`)
    // A voter who comes back after the end reads the same result on the voter page.
    await secondPage.goto(links[1])
    await expectChecked(secondPage, layout, plan.expected)
    await expect(secondPage.getByRole('link', { name: /public explorer/ })).toHaveAttribute('href', new RegExp(`^${EXPLORER_URL}/elections/${electionId}`))

    record({ mode, layout, electionId, code: finalCode, replacedCode: firstCode, title, voters: 2, ballots: 3 })
  })
}

test('yes/no list: a ballot whose proving code did not load is kept and sent on a retry; approved and did not approve', async ({ page, browser, request }) => {
  const electionId = await createVote(page, { mode: 'links', layout: 'yesno', title: uniqueTitle('yesno', 'links'), voters: 2 })
  const links = await voterLinks(page)

  // The first voter's proving worker does not load on the first try: nothing is sent, the choices stay.
  const first = await voterPage(browser)
  const watch = await watchProving(first)
  await first.goto(links[0])
  await expect(first.getByTestId('vote-button')).toBeVisible({ timeout: 180_000 })
  await answer(first, 'yesno', [0, 1])
  await expectAccessible(first, '/vote (yesno)')
  await first.route(/worker[.-]browser/, (route) => route.abort())
  await first.getByTestId('vote-button').click()
  await expect(first.getByTestId('vote-error')).toContainText('Your choices are still here, and nothing was sent', { timeout: 60_000 })
  await expectAccessible(first, '/vote (could not prove)')
  await shot(first, 'proving-failed')
  expect(await hubCounts(request, electionId)).toEqual([0, 0])
  await expect(first.getByTestId('option-card').nth(1)).toHaveAttribute('data-state', 'checked')
  await first.unroute(/worker[.-]browser/)
  await first.getByTestId('retry-vote').click()
  await sentCode(first)
  await expect(first.getByTestId('sent-choices')).toHaveText('Approve the budget, Renew the board')
  await expectProvenInWorker(watch, false)

  // The second voter approves one statement; the sending screen is caught while the proof runs.
  const secondPage = await voterPage(browser)
  await secondPage.goto(links[1])
  await expect(secondPage.getByTestId('vote-button')).toBeVisible({ timeout: 180_000 })
  await answer(secondPage, 'yesno', [0])
  await secondPage.getByTestId('vote-button').click()
  await expect(secondPage.getByTestId('sending')).toContainText('takes a few seconds')
  // Only for the screenshot: a fast machine may leave the proving step before a wait could see it.
  if (SCREENS_DIR) await secondPage.locator('li[data-phase=proving][aria-current=step]').waitFor()
  await shot(secondPage, 'proving-progress', false)
  await sentCode(secondPage)
  expect(await hubCounts(request, electionId)).toEqual([2, 2])

  await closeAndWait(page, electionId)
  const expected: Expected = { values: ['2 approved', '1 approved', '0 approved'], details: ['0 did not approve', '1 did not approve', '2 did not approve'] }
  await expectChecked(page, 'yesno', expected)
  await expect(page.getByTestId('question-result')).not.toContainText(/\bNo\b/)
  await expectAccessible(page, '/manage (yesno result)')
  await shot(page, 'results-yesno')
  await secondPage.goto(links[1])
  await expectChecked(secondPage, 'yesno', expected)
})
