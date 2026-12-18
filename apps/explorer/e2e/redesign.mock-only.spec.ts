/**
 * The redesigned pages against fixtures only the mock can stage: named questions, totals that do
 * not add up, a forged description, a hub of schema 16, verification codes and hub links.
 */
import { expect, test, type Page } from '@playwright/test'
import {
  BROKEN_TOTAL,
  MOCK_HUBS,
  mockElection,
  mockHex,
  mockReceiptCode,
  mockTrustedList,
} from '../src/mocks/fixtures'
import { MOCK } from './env'
import { openHubMenu, closeHubMenu, openTab, pasteTrustedList, runVerification, switchHub, useNoList } from './helpers'

const [stock, verified] = MOCK_HUBS
const hub = (h: typeof stock) => ({ name: h.verified ? ('verified' as const) : ('stock' as const), url: h.url, verified: h.verified })

test.skip(!MOCK, 'needs the mock hubs (E2E_MOCK=1)')
test.use({ viewport: { width: 1440, height: 900 } })

const open = async (page: Page, h: typeof stock, key: string, tab?: string) => {
  await page.goto('/')
  await switchHub(page, hub(h))
  await page.goto(`/elections/${mockElection(h, key).electionId}${tab ? `?tab=${tab}` : ''}`)
  await expect(page.getByTestId('election-title')).toBeVisible()
}

test('the dashboard has tiles, the donut, the warden strip, titled elections and the way to "how it works"', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await expect(page.getByTestId('tile-elections').getByTestId('figure-value')).toHaveText(String(stock.elections.length))
  await expect(page.getByTestId('tile-wardens').getByTestId('figure-value')).toHaveText('2 online of 3')
  await expect(page.getByTestId('states-donut-total')).toHaveText(String(stock.elections.length))
  await expect(page.getByTestId('states-donut-legend-item')).toHaveCount(6)
  await expect(page.getByTestId('warden-strip').getByRole('link')).toHaveCount(3)
  await expect(page.getByTestId('warden-strip')).toContainText('online since')
  await expect(page.getByTestId('tile-wardens')).toContainText('not a check of their work')
  // The hub's own title where it reports one, the short id where it does not.
  const links = page.getByRole('table', { name: 'Elections' }).getByTestId('election-link')
  await expect(links.first()).toHaveText('Community garden opening hours')
  await expect(links.nth(1)).toHaveText(`Election ${mockElection(stock, 'ceremony').electionId.slice(0, 8)}`)
  await expect(page.getByTestId('how-entry')).toContainText('How it works')
  await page.goto('/elections?state=finished')
  await expect(page.getByRole('table', { name: 'Elections' })).toContainText('Board election 2026')
})

test('results by question: names, votes, shares, points for a ranking, and one block after a check', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await pasteTrustedList(page, mockTrustedList(stock))
  await page.goto(`/elections/${mockElection(stock, 'board').electionId}?check=manual`)
  await expect(page.getByTestId('election-title')).toHaveText('Board election 2026')
  await expect(page.getByTestId('election-title')).toHaveAttribute('data-titled', 'true')
  await expect(page.getByTestId('election-description')).toContainText('Pick the next board of the neighbourhood association.')
  await expect(page.getByTestId('description-source')).toContainText('written by the organizer; bound to this election id, checked')
  await expect(page.getByTestId('description-source')).toContainText("ballot rules were checked by the voter's app, not proven")
  await expect(page.getByTestId('voting-window')).toContainText('Voting closed')

  const block = page.getByTestId('result-block')
  await expect(block).toHaveCount(1)
  const questions = block.getByTestId('question')
  await expect(questions).toHaveCount(3)
  const chair = questions.nth(0)
  await expect(chair).toContainText('Who should chair the board?')
  await expect(chair.getByTestId('result-bars-row').first()).toContainText('Ana Soler')
  await expect(chair.getByTestId('result-bars-row').first()).toContainText('Most votes')
  await expect(chair.getByTestId('result-bars-value').first()).toHaveText('4 votes')
  await expect(chair.getByTestId('result-bars-share')).toHaveText(['57%', '29%', '14%'])
  await expect(chair.getByTestId('result-bars-row').last()).toContainText('Blank vote')
  // Several picks per voter: shares are of the 7 ballots counted.
  await expect(questions.nth(1).getByTestId('result-bars-share')).toHaveText(['71%', '57%', '29%'])
  const ranking = questions.nth(2)
  await expect(ranking.getByTestId('result-bars-value').first()).toHaveText('9 points')
  await expect(ranking.getByTestId('result-bars-share')).toHaveCount(0)
  await expect(ranking.getByTestId('points-help')).toContainText('points, not votes')
  await expect(block.getByTestId('counted-line')).toContainText('7 ballots')
  await expect(block).toContainText('Ballots are not proven valid in this election: a dishonest voter could have changed these totals.')
  await expect(block).toContainText('Reported by the hub, not checked yet')
  // The table view holds the same numbers.
  await chair.getByTestId('result-bars-toggle-table').click()
  await expect(chair.getByRole('table')).toContainText('Ana Soler')

  await expect(await runVerification(page)).toHaveText('The count is correct')
  await expect(page.getByTestId('result-block')).toHaveCount(1)
  await expect(block.getByTestId('question')).toHaveCount(3)
  await expect(block.getByTestId('result-mark')).toContainText('checked by your browser: these totals are the sum of the counted ballots')
  await expect(page.getByTestId('check-match')).toContainText('matches the published results')
  await expect(block).not.toContainText('not checked yet')
  // The panel holds the verdict only: no totals outside the block.
  await expect(page.getByTestId('verification-report').getByTestId('result-bars')).toHaveCount(0)
  await expect(page.getByTestId('verification-report').getByTestId('tally-value')).toHaveCount(0)
})

test('without a trusted list the mark says "consistent with this hub\'s own data" and never "verified"', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await useNoList(page)
  await page.goto(`/elections/${mockElection(stock, 'board').electionId}`)
  await runVerification(page, /Run a self-consistency check/)
  const mark = page.getByTestId('result-mark')
  await expect(mark).toContainText("consistent with this hub's own data, not independently checked")
  await expect(mark).not.toContainText(/verified/i)
  await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'self')
  await expect(page.getByTestId('result-block')).toHaveCount(1)
})

test('a refuted or incomplete check leaves the result block unmarked', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await pasteTrustedList(page, mockTrustedList(stock))
  for (const [key, verdict] of [
    ['tampered', 'Refuted'],
    ['cutoff', 'Incomplete'],
  ]) {
    await page.goto(`/elections/${mockElection(stock, key).electionId}`)
    await expect(await runVerification(page)).toHaveText(verdict)
    await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'none')
    await expect(page.getByTestId('result-mark')).toHaveCount(0)
    await expect(page.getByTestId('check-match')).toHaveCount(0)
  }
})

test('totals that do not add up are shown exactly, with the notice and no percentage', async ({ page }) => {
  await open(page, stock, 'broken-totals')
  const question = page.getByTestId('question')
  await expect(question).toHaveAttribute('data-consistent', 'false')
  await expect(question).toContainText('These totals do not add up: at least one ballot broke the voting rules.')
  await expect(question.getByTestId('raw-total')).toHaveText([BROKEN_TOTAL, '2'])
  await expect(question).not.toContainText('%')
  await expect(question.getByTestId('result-bars')).toHaveCount(0)
  await expect(question).not.toContainText('Most votes')
})

test('a description that does not match its election is never shown', async ({ page }) => {
  const e = mockElection(stock, 'forged-description')
  await open(page, stock, 'forged-description')
  await expect(page.getByTestId('election-title')).toHaveText(`Election ${e.electionId.slice(0, 8)}`)
  await expect(page.getByText("This election's description does not match its settings")).toBeVisible()
  await expect(page.getByTestId('raw-fields')).toContainText('Field 0')
  await expect(page.getByTestId('raw-fields')).toContainText('Field 1')
  await expect(page.getByTestId('question')).toHaveCount(0)
  await expect(page.getByRole('main')).not.toContainText('Forged')
})

test('an open poll is named as informal, and its page says until when people can vote', async ({ page }) => {
  await open(page, stock, 'open')
  await expect(page.getByTestId('election-title')).toHaveText('Community garden opening hours')
  await expect(page.getByTestId('voting-window')).toContainText(/Voting until .* UTC/)
  await expect(page.getByTestId('result-block')).toContainText('Open poll: read these results as informal')
  await expect(page.getByTestId('result-block')).toContainText('No results yet')
})

test('participation: a turnout gauge for a census, a plain count for a credential service', async ({ page }) => {
  await open(page, stock, 'board', 'participation')
  const turnout = page.getByTestId('turnout')
  await expect(turnout).toHaveAttribute('data-eligibility', 'census')
  await expect(turnout.getByTestId('gauge-percent')).toHaveText('67%')
  await expect(turnout.getByTestId('gauge-exact')).toHaveText('8 of 12 voters')
  const figure = (name: string) => page.getByTestId(`figure-${name}`).getByTestId('figure-value')
  await expect(figure('voters')).toHaveText('8')
  await expect(figure('ballots')).toHaveText('9')
  await expect(figure('revotes')).toHaveText('1')
  await expect(figure('excluded')).toHaveText('1')
  await expect(figure('counted')).toHaveText('7')
  await expect(page.getByText("as stated by voters' devices")).toBeVisible()
  await expect(page.getByTestId('activity-bars')).toBeVisible()

  await page.goto(`/elections/${mockElection(stock, 'main').electionId}?tab=participation`)
  await expect(page.getByTestId('turnout')).toHaveAttribute('data-eligibility', 'csp')
  await expect(page.getByTestId('turnout')).toContainText('up to 1,000 may take part')
  await expect(page.getByTestId('gauge')).toHaveCount(0)
})

test('the tabs follow the address, and the committee grid leads to a warden’s page', async ({ page }) => {
  await open(page, stock, 'board')
  await openTab(page, 'Committee')
  await expect(page).toHaveURL(/\?tab=committee$/)
  await page.reload()
  await expect(page.getByTestId('committee-grid')).toHaveAttribute('data-threshold', '2')
  const cell = page.getByTestId('committee-grid-cell').first()
  await expect(cell).toContainText('Sum published')
  await expect(cell.getByTestId('fact-acks')).toHaveText('Signed 3 of the last 3 batches')
  await expect(cell.getByTestId('fact-complaints')).toHaveText('No complaints')
  await cell.getByRole('link').click()
  await expect(page).toHaveURL(new RegExp(`/wardens/${stock.wardens[0].wardenId}$`))
  await expect(page.getByTestId('warden-name')).toHaveText(stock.wardens[0].displayName)
  // "Online" is the hub reaching it now, said not to be a mark for its work, with its last result beside it.
  await expect(page.getByTestId('warden-connected')).toContainText('Online')
  await expect(page.getByTestId('warden-connected')).not.toContainText('Connected')
  await expect(page.getByTestId('warden-since')).toContainText('Online since')
  await expect(page.getByRole('main')).toContainText('It does not show that the warden did its work correctly')
  await expect(page.getByTestId('warden-election-count').getByTestId('warden-work')).toContainText('Last result it helped publish:')
  await expect(page.getByTestId('warden-election-count').getByTestId('figure-value')).toHaveText(String(stock.elections.length))
  await expect(page.getByTestId('election-row')).toHaveCount(5)
  await expect(page.getByTestId('warden-part').first()).toHaveText('Storing ballots')
  const published = page.getByTestId('warden-part').filter({ hasText: 'Published its piece of the result' }).first()
  await expect(published).toBeVisible()
  // Its part links to where it is shown with the other wardens': the election's Committee tab.
  await expect(published).toHaveAttribute('href', /\/elections\/[0-9a-f]{64}\?tab=committee$/)
  // The wardens list links to the same page.
  await page.goto('/wardens')
  await expect(page.getByTestId('warden-row')).toHaveCount(3)
  await expect(page.getByTestId('warden-elections').first()).toHaveText(`Guards ${stock.elections.length} elections`)
  await expect(page.getByTestId('warden-row').first().getByTestId('warden-connection')).toHaveText('Online now')
  const work = page.getByTestId('warden-row').first().getByTestId('warden-work')
  await expect(work).toHaveAttribute('data-work', 'published')
  await expect(work.getByRole('link')).toHaveAttribute('href', /\?tab=committee$/)
  await page.getByTestId('warden-row').first().getByRole('link').first().click()
  await expect(page.getByTestId('warden-name')).toBeVisible()
})

test('a verified election’s committee shows each warden’s part in the freeze and its complaints', async ({ page }) => {
  await open(page, verified, 'main', 'committee')
  const cells = page.getByTestId('committee-grid-cell')
  await expect(cells.nth(0).getByTestId('fact-freeze')).toHaveText('Freeze: ready, acknowledged')
  await expect(cells.nth(0).getByTestId('fact-complaints')).toHaveText('1 complaint')
  await expect(cells.nth(2).getByTestId('fact-complaints')).toHaveText('No complaints')
})

test('on a hub of schema 16 what is missing reads "not available" and nothing fails', async ({ page }) => {
  const main = mockElection(verified, 'main')
  await open(page, verified, 'main')
  await expect(page.getByTestId('election-title')).toHaveText(`Election ${main.electionId.slice(0, 8)}`)
  await expect(page.getByTestId('election-title')).toHaveAttribute('data-titled', 'false')
  await expect(page.getByText("This election's description does not match its settings")).toHaveCount(0)
  await expect(page.getByTestId('timeline-note')).toContainText('not available on this hub')
  await expect(page.getByTestId('election-timeline-step')).toHaveCount(5)
  await expect(page.getByTestId('election-timeline-time')).toHaveCount(0)
  await openTab(page, 'Participation')
  await expect(page.getByTestId('activity-unavailable')).toContainText('not available on this hub')
  await expect(page.getByTestId('figure-counted')).toHaveCount(0)
  await expect(page.getByTestId('figure-voters').getByTestId('figure-value')).toHaveText('8')
  // The lists show ids where the hub reports no title.
  await page.goto('/elections')
  await expect(page.getByTestId('election-link').first()).toHaveText(/^Election [0-9a-f]{8}$/)
  await page.goto('/wardens')
  await expect(page.getByTestId('warden-elections').first()).toHaveText('Elections guarded: not available')
  await expect(page.getByTestId('warden-seen').first()).toHaveText('not available')
  await page.getByTestId('warden-row').last().getByRole('link').first().click()
  await expect(page.getByTestId('warden-name')).toHaveText(verified.wardens[2].displayName)
  await expect(page.getByTestId('warden-connected')).toContainText('Offline')
  await expect(page.getByTestId('warden-since')).toContainText('Last recorded')
  await expect(page.getByTestId('warden-since')).toContainText('not available')
  await expect(page.getByTestId('warden-election-count')).toContainText('not available')
  await expect(page.getByTestId('warden-elections-unavailable')).toBeVisible()
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('a disconnected warden’s time is labelled "last recorded"', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await page.goto('/wardens')
  const away = page.getByTestId('warden-row').nth(1)
  await expect(away.getByTestId('warden-connection')).toHaveAttribute('data-connected', 'false')
  await expect(away.getByTestId('warden-seen')).toHaveText(/^last recorded .+ ago$/)
  await expect(page.getByTestId('warden-row').first().getByTestId('warden-seen')).toHaveText(/^online since .+ ago$/)
  await away.getByRole('link').first().click()
  await expect(page.getByTestId('warden-since')).toContainText('Last recorded')
  await expect(page.getByTestId('warden-since')).toContainText('not the moment it left')
})

test('a link may name a configured hub, and any other hub is refused', async ({ page }) => {
  const main = mockElection(verified, 'main')
  await page.goto('/')
  await switchHub(page, hub(stock))
  // The verified hub is in this site's list: the link switches to it and the election opens.
  await page.goto(`/elections/${main.electionId}?hub=${encodeURIComponent(verified.url)}`)
  await expect(page.getByTestId('election-title')).toBeVisible()
  await expect(page.getByText('This link names a hub this site does not use')).toHaveCount(0)
  await expect((await openHubMenu(page)).getByTestId('current-hub')).toHaveText(verified.url)
  await closeHubMenu(page)
  // A hub outside the list is never followed.
  for (const path of [`/elections/${main.electionId}`, '/verify']) {
    await page.goto(`${path}?hub=${encodeURIComponent('https://hub.example.org')}`)
    await expect(page.getByText('This link names a hub this site does not use')).toBeVisible()
    await expect((await openHubMenu(page)).getByTestId('current-hub')).toHaveText(verified.url)
    await closeHubMenu(page)
  }
  await page.goto(`/verify?hub=${encodeURIComponent(stock.url)}`)
  await expect(page.getByText('This link names a hub this site does not use')).toHaveCount(0)
  await expect((await openHubMenu(page)).getByTestId('current-hub')).toHaveText(stock.url)
})

test('a verification code in the address is followed step by step and checked', async ({ page }) => {
  const main = mockElection(verified, 'main')
  const code = mockReceiptCode(main, [2, 1])
  await page.goto('/')
  await switchHub(page, hub(verified))
  await pasteTrustedList(page, mockTrustedList(verified))
  await page.goto(`/verify#${code}`)
  await expect(page.getByLabel('Verification code or receipt')).toHaveValue(code)
  await expect(page.getByTestId('hub-receipt-status')).toHaveAttribute('data-status', 'logged')
  const steps = page.getByTestId('vote-journey-step')
  await expect(steps).toHaveText([/Sent/, /Stored by the wardens and logged.*in batch 2/, /Counted/])
  await expect(steps.nth(2)).toHaveAttribute('data-status', 'done')
  await expect(page.getByTestId('receipt-election')).toContainText(`Election ${main.electionId.slice(0, 8)}`)
  // The code carries the settings the voter saw, so the light check can run.
  await page.getByRole('button', { name: 'Run the light check' }).click()
  await expect(page.getByTestId('verdict-badge')).toHaveText('The signed list of counted ballots is genuine')
  await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', 'true')
  await page.getByRole('button', { name: 'Run the full check' }).click()
  await expect(page.getByTestId('verification-report')).toContainText('Whole election', { timeout: 15_000 })
  await expect(page.getByTestId('receipt-fate')).toHaveAttribute('data-counted', 'true')
  // No totals on this page: they live on the election's page.
  await expect(page.getByTestId('tally-value')).toHaveCount(0)
})

test('a pasted code, an old link and a wrong text', async ({ page }) => {
  const main = mockElection(verified, 'main')
  await page.goto('/')
  await switchHub(page, hub(verified))
  await pasteTrustedList(page, mockTrustedList(verified))
  await page.goto('/verify')
  const field = page.getByLabel('Verification code or receipt')
  await field.fill('not a code')
  await page.getByRole('button', { name: 'Check this code' }).click()
  await expect(page.getByTestId('code-error')).toContainText('That is not a verification code')
  await expect(page.getByTestId('vote-journey')).toHaveCount(0)

  // A superseded ballot: logged, then replaced by the voter's later one.
  const code = mockReceiptCode(main, [0, 2])
  await field.fill(` ${code}\n`)
  await page.getByRole('button', { name: 'Check this code' }).click()
  await expect(page).toHaveURL(new RegExp(`/verify#${code}$`))
  await expect(page.getByTestId('code-error')).toHaveCount(0)
  const last = page.getByTestId('vote-journey-step').nth(2)
  await expect(last).toContainText('Replaced by a newer vote from the same voter')
  await expect(last).toHaveAttribute('data-status', 'replaced')
  await expect(last).not.toContainText(/failed|rejected/i)
  await expect(last.getByTestId('replaced-advice')).toHaveText(
    'Nothing to do if you voted again: only the latest ballot counts.'
  )
  await expect(last.getByTestId('replaced-organizer')).toHaveText('Only if you did not change your vote yourself, let the organizer know.')

  // A code of other settings is the code's problem: a warning, never "refuted".
  const other = mockReceiptCode(main, [0, 0], mockHex('some other params'))
  await field.fill(other)
  await page.getByRole('button', { name: 'Check this code' }).click()
  await page.getByRole('button', { name: 'Run the light check' }).click()
  await expect(page.getByTestId('verdict-badge')).toHaveText("This receipt does not match the election's signed parameters")
  await expect(page.getByTestId('verification-report')).toHaveAttribute('data-verdict', 'incomplete')

  // The old link form still opens.
  await page.goto('/')
  await page.goto(`/verify#${main.electionId}/${mockElection(verified, 'main').quarantined[0]}`)
  await expect(page.getByTestId('hub-receipt-status')).toHaveAttribute('data-status', 'quarantined')
  await expect(page.getByTestId('vote-journey-step').nth(1)).toContainText('Held back, not logged yet')
})

test('every glossary term opens its help, on every page', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  const board = mockElection(stock, 'board').electionId
  const seen = new Set<string>()
  for (const path of [
    '/',
    '/how-it-works',
    '/wardens',
    `/wardens/${stock.wardens[0].wardenId}`,
    '/verify',
    `/elections/${board}`,
    `/elections/${board}?tab=participation`,
    `/elections/${board}?tab=committee`,
    `/elections/${board}?tab=log`,
    `/elections/${board}?tab=technical`,
  ]) {
    await page.goto(path)
    const terms = page.getByRole('main').locator('[data-glossary]:visible')
    await expect(terms.first()).toBeVisible()
    for (let i = 0; i < (await terms.count()); i++) {
      seen.add((await terms.nth(i).getAttribute('data-glossary'))!)
      await terms.nth(i).click()
      const help = page.getByTestId('glossary-popover').filter({ visible: true })
      await expect(help).toHaveCount(1)
      await expect(help).toContainText(/\w+ \w+/)
      await page.keyboard.press('Escape')
      await expect(help).toHaveCount(0)
    }
  }
  // The words an outsider meets first are all explained somewhere.
  for (const id of ['warden', 'hub', 'threshold', 'committee', 'stock', 'receipt', 'trusted-wardens', 'revote', 'excluded', 'census']) {
    expect(seen, id).toContain(id)
  }
  await page.goto('/how-it-works')
  await expect(page.getByTestId('glossary-list').locator('[data-glossary-entry]')).toHaveCount(25)
})

test('a small finished election is checked as its page opens, and the result block shows the outcome', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await pasteTrustedList(page, mockTrustedList(stock))
  await page.goto(`/elections/${mockElection(stock, 'board').electionId}`)
  // Nothing is pressed: the page starts the check and the mark follows the trusted list.
  const block = page.getByTestId('result-block')
  await expect(block).toHaveAttribute('data-mark', 'checked', { timeout: 15_000 })
  await expect(block.getByTestId('result-mark')).toContainText('checked by your browser: these totals are the sum of the counted ballots')
  await expect(block.getByTestId('trust-short')).toHaveText('In short: the count adds up, but nothing proves that each ballot followed the rules.')
  await expect(block.getByTestId('ballots-unproven')).toContainText('Ballots are not proven valid in this election: a dishonest voter could have changed these totals.')
  await expect(page.getByTestId('verdict-badge')).toHaveText('The count is correct')
  await expect(page.getByTestId('auto-check')).toContainText('started this check by itself')
  await expect(page.getByRole('button', { name: 'Verify again' })).toBeEnabled()
  await expect(block).toHaveCount(1)
})

test('the automatic check against the hub’s own list is worded as self-consistency, never "verified"', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await useNoList(page)
  await page.goto(`/elections/${mockElection(stock, 'board').electionId}`)
  const block = page.getByTestId('result-block')
  await expect(block).toHaveAttribute('data-mark', 'self', { timeout: 15_000 })
  const mark = block.getByTestId('result-mark')
  await expect(mark).toContainText("consistent with this hub's own data, not independently checked")
  await expect(mark).not.toContainText(/verified|checked by your browser/i)
  await expect(page.getByTestId('verdict-badge')).toHaveAttribute('data-self-consistency', 'true')
  await expect(page.getByTestId('verdict-badge')).not.toContainText(/verified/i)
  await expect(page.getByTestId('auto-check')).toBeVisible()
})

test('a large election, an open one and a page opened with ?check=manual wait for the reader', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(verified))
  await pasteTrustedList(page, mockTrustedList(verified))
  // 3,000 ballots are far above the automatic limit: the button stays, with the reason.
  await page.goto(`/elections/${mockElection(verified, 'many-proofs').electionId}`)
  await expect(page.getByTestId('auto-check-skipped')).toContainText('only downloads up to 4.0 MB start by themselves')
  await expect(page.getByRole('button', { name: 'Verify this election' })).toBeEnabled()
  await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'none')
  await expect(page.getByTestId('count-unchecked')).toContainText('too large to check without asking')
  await expect(page.getByTestId('verification-report')).toHaveCount(0)

  await page.goto(`/elections/${mockElection(verified, 'open').electionId}`)
  await expect(page.getByTestId('nothing-to-check')).toBeVisible()
  await expect(page.getByTestId('verification-plan')).toBeVisible()
  await expect(page.getByTestId('verification-report')).toHaveCount(0)
  await expect(page.getByTestId('verification-progress')).toHaveCount(0)

  await page.goto(`/elections/${mockElection(verified, 'main').electionId}?check=manual`)
  await expect(page.getByTestId('verification-plan')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Verify this election' })).toBeEnabled()
  await expect(page.getByTestId('verification-report')).toHaveCount(0)
  await expect(page.getByTestId('result-block')).toHaveAttribute('data-mark', 'none')
})

test('elections of the same title are told apart by date and id, in the list and on the page', async ({ page }) => {
  await page.goto('/')
  await switchHub(page, hub(stock))
  await page.goto('/elections')
  const rows = page.getByTestId('election-row')
  await expect(rows.first().getByTestId('election-tell')).toHaveText(/^Voting (started|starts) \d{2} \w{3} \d{4}, \d{2}:\d{2} UTC · id [0-9a-f]{8}/)
  const tells = await page.getByTestId('election-tell').allTextContents()
  expect(new Set(tells).size).toBe(tells.length)
  const board = mockElection(stock, 'board')
  await page.goto(`/elections/${board.electionId}?check=manual`)
  await expect(page.getByTestId('election-identity')).toContainText(/Created \d{2} \w{3} \d{4}, \d{2}:\d{2} UTC/)
  // The three counts explain each other.
  await expect(page.getByTestId('head-voters')).toContainText('People who voted')
  await expect(page.getByTestId('head-ballots')).toContainText(/nobody voted again|replaced when the voter voted again/)
  await expect(page.getByTestId('head-turnout')).toContainText(/on the voter list voted|No voter list/)
})
