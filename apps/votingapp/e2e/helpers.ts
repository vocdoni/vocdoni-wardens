import { expect, type Browser, type Page } from '@playwright/test'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { expectAccessible } from './axe'
import { ELECTIONS_FILE, GATE_OUTBOX, SCREENS_DIR } from './env'

export type Mode = 'links' | 'email' | 'open'
export type Layout = 'single' | 'multiple' | 'ranked' | 'yesno'

/** What the explorer suite reads about each election made here: one per access mode. */
export interface Described {
  mode: Mode
  layout: Layout
  electionId: string
  /** The final code of the first voter: counted. */
  code: string
  /** The first voter's earlier code: replaced by `code`. */
  replacedCode: string
  title: string
  voters: number
  ballots: number
}

/** Adds an election to the results file, replacing an earlier one of the same mode. */
export const record = (entry: Described) => {
  let all: Described[] = []
  try {
    all = JSON.parse(readFileSync(ELECTIONS_FILE, 'utf8')) as Described[]
  } catch {
    // The first election of the run.
  }
  mkdirSync(dirname(ELECTIONS_FILE), { recursive: true })
  writeFileSync(ELECTIONS_FILE, JSON.stringify([...all.filter((e) => e.mode !== entry.mode), entry], null, 2))
}

/** A screenshot of the page as it is, when the run asks for them (E2E_SCREENS_DIR). */
export const shot = async (page: Page, name: string, whole = true) => {
  if (!SCREENS_DIR) return
  mkdirSync(SCREENS_DIR, { recursive: true })
  if (!whole) return void (await page.screenshot({ path: join(SCREENS_DIR, `${name}.png`) }))
  // The viewport grows to the page for the shot: a full-page capture would draw the sticky header twice.
  const size = page.viewportSize() ?? { width: 1280, height: 900 }
  await page.setViewportSize({ width: size.width, height: await page.evaluate(() => document.documentElement.scrollHeight) })
  await page.screenshot({ path: join(SCREENS_DIR, `${name}.png`) })
  await page.setViewportSize(size)
}

/** Each layout's ballot as the editor gets it: three lines and the layout's own rule. */
export const BALLOTS: Record<Layout, { question: string; lines: string[] }> = {
  single: { question: 'Which colour for the logo?', lines: ['Red', 'Green', 'Blue'] },
  multiple: { question: 'Which days can you rehearse?', lines: ['Monday', 'Tuesday', 'Wednesday'] },
  ranked: { question: 'Put the drinks in order', lines: ['Tea', 'Coffee', 'Water'] },
  yesno: { question: 'Proposals of the assembly', lines: ['Approve the budget', 'Renew the board', 'Move the office'] },
}

/** What a voter picks: the lines to tick, in order for a ranking. Single choice's blank vote is line 3. */
export type Pick = number[]

export const uniqueTitle = (layout: Layout, mode: Mode) =>
  `E2E ${layout} ${mode} ${new Date().toISOString().slice(11, 19)} ${Math.random().toString(36).slice(2, 6)}`

/** Fills the editor's ballot for a layout: its lines, and the rule this suite uses for it. */
export const fillBallot = async (page: Page, layout: Layout) => {
  const { lines } = BALLOTS[layout]
  await page.getByTestId(`layout-${layout}`).click()
  await expect(page.getByTestId('ballot-editor')).toHaveAttribute('data-layout', layout)
  while ((await page.getByTestId('option-editor').count()) < lines.length) await page.getByTestId('add-option').click()
  const word = layout === 'yesno' ? 'Statement' : 'Option'
  for (const [i, name] of lines.entries()) await page.getByLabel(`${word} ${i + 1}`, { exact: true }).fill(name)
  // Single choice with a blank vote; multiple choice from none to two of the three.
  if (layout === 'single') await page.getByText('Add a “Blank vote” option').click()
  if (layout === 'multiple') {
    await page.getByTestId('limit-min').selectOption('0')
    await expect(page.getByTestId('select-none-note')).toBeVisible()
  }
}

/** Writes a vote of one layout and creates it. Returns its id. */
export const createVote = async (
  page: Page,
  vote: { mode: Mode; layout: Layout; title: string; voters?: number; emails?: string[]; max?: number }
) => {
  const { mode, layout } = vote
  await page.goto('/new')
  await expect(page.getByTestId('create')).toBeEnabled()
  await page.getByLabel('Title', { exact: true }).fill(vote.title)
  await page.getByRole('textbox', { name: 'Description', exact: true }).fill(`${BALLOTS[layout].question}\nWritten by the end-to-end test.`)
  await fillBallot(page, layout)

  await page.getByTestId(`access-${mode}`).getByRole('radio').click()
  if (mode === 'links') await page.getByLabel('How many voters').fill(String(vote.voters))
  if (mode === 'email') await page.getByLabel('Voters’ e-mail addresses').fill((vote.emails ?? []).join('\n'))
  if (mode === 'open') await page.getByLabel('Most people who may take part').fill(String(vote.max))

  await page.getByTestId('create').click()
  await expect(page).toHaveURL(/\/manage\/[0-9a-f]{64}$/, { timeout: 120_000 })
  return /[0-9a-f]{64}$/.exec(page.url())![0]
}

/** What the proving of one page showed: the SDK's workers, in-process WASM, and the main thread's longest pause. */
export interface Watch {
  workers: string[]
  inline: string[]
  phases: () => Promise<string[]>
  /** From the proving step's start to the sending step's, of the last send. */
  provingMs: () => Promise<number>
  longestPauseMs: () => Promise<number>
}

/**
 * Watches a voter's page from before it loads: the workers it starts, any request for the SDK's
 * in-process build, the steps the sending screen went through and how long the page ever froze.
 */
export const watchProving = async (page: Page): Promise<Watch> => {
  const workers: string[] = []
  const inline: string[] = []
  page.on('worker', (worker) => workers.push(worker.url()))
  page.on('request', (request) => {
    if (/inline[.-][\w.-]*js/.test(request.url())) inline.push(request.url())
  })
  await page.addInitScript(() => {
    const state = { phases: [] as string[], at: {} as Record<string, number>, pause: 0, last: performance.now() }
    Object.assign(window, { __watch: state })
    setInterval(() => {
      const now = performance.now()
      state.pause = Math.max(state.pause, now - state.last)
      state.last = now
    }, 50)
    new MutationObserver(() => {
      const phase = document.querySelector('[data-testid=phase-list] li[aria-current=step]')?.getAttribute('data-phase')
      if (!phase || state.phases[state.phases.length - 1] === phase) return
      state.phases.push(phase)
      state.at[phase] = performance.now()
    }).observe(document, { subtree: true, childList: true, attributes: true, attributeFilter: ['aria-current'] })
  })
  const read = <T>(key: 'phases' | 'pause' | 'at') => page.evaluate((k) => (window as unknown as { __watch: Record<string, unknown> }).__watch[k], key) as Promise<T>
  const provingMs = async () => {
    const at = await read<Record<string, number>>('at')
    return Math.round(at.sending - at.proving)
  }
  return { workers, inline, phases: () => read<string[]>('phases'), provingMs, longestPauseMs: () => read<number>('pause') }
}

/** A voter in a browser of its own, as a real one would be. */
export const voterPage = async (browser: Browser) => (await browser.newContext({ viewport: { width: 1000, height: 900 } })).newPage()

/** Sets the ballot to exactly `pick`, whatever the page had filled in. */
export const answer = async (page: Page, layout: Layout, pick: Pick) => {
  const ballot = page.getByTestId('question')
  await expect(ballot).toHaveAttribute('data-layout', layout)
  const cards = ballot.getByTestId('option-card')
  if (layout === 'single') {
    await cards.nth(pick[0]).click()
  } else if (layout === 'ranked') {
    const again = ballot.getByRole('button', { name: 'Start over' })
    if (await again.isVisible()) await again.click()
    for (const i of pick) await cards.nth(i).click()
  } else {
    // Untick first: a multiple choice ballot that is full takes no new tick.
    for (const want of [false, true]) {
      for (let i = 0; i < (await cards.count()); i++) {
        const checked = (await cards.nth(i).getAttribute('data-state')) === 'checked'
        if (checked !== pick.includes(i) && pick.includes(i) === want) await cards.nth(i).click()
      }
    }
  }
  await expect(ballot).toHaveAttribute('data-valid', '')
  await expect(page.getByTestId('vote-button')).toBeEnabled()
}

/** Opens a voter's link, votes and returns the verification code. */
export const vote = async (page: Page, link: string, layout: Layout, pick: Pick, axeAs?: string) => {
  await page.goto(link)
  // The vote opens when the wardens are ready, a minute at most; the page waits for it.
  await expect(page.getByTestId('vote-button')).toBeVisible({ timeout: 180_000 })
  await answer(page, layout, pick)
  if (axeAs) await expectAccessible(page, axeAs)
  await page.getByTestId('vote-button').click()
  return sentCode(page)
}

/**
 * Votes and opens the link again at once, while the ballot most likely waits in the hub's queue:
 * the page resumes the wait and shows the ballot stored. Returns the code and the state shown
 * before the visit ended.
 */
export const voteAndComeBack = async (page: Page, link: string, layout: Layout, pick: Pick) => {
  await page.goto(link)
  await expect(page.getByTestId('vote-button')).toBeVisible({ timeout: 180_000 })
  await answer(page, layout, pick)
  await page.getByTestId('vote-button').click()
  await expect(page.getByTestId('voted')).toBeVisible({ timeout: 180_000 })
  const before = await page.getByTestId('code-state').getAttribute('data-state')
  const shown = (await page.getByTestId('verification-code').textContent())?.trim() ?? ''
  await page.goto(link)
  const code = await sentCode(page)
  expect(code).toBe(shown)
  return { before, code }
}

/** Changes the vote on the voter's page and returns the new code, which says it replaced one. */
export const revote = async (page: Page, layout: Layout, pick: Pick) => {
  await page.getByTestId('change-vote').click()
  await expect(page.getByTestId('change-note')).toBeVisible()
  await answer(page, layout, pick)
  await page.getByTestId('vote-button').click()
  const code = await sentCode(page)
  await expect(page.getByTestId('replaced-note')).toBeVisible()
  return code
}

export const sentCode = async (page: Page) => {
  await expect(page.getByTestId('voted')).toBeVisible({ timeout: 180_000 })
  // The code shows at once, while the ballot waits in the hub's queue; then the wardens store it.
  await expect(page.getByTestId('code-state')).toHaveAttribute('data-state', 'stored', { timeout: 180_000 })
  const code = (await page.getByTestId('verification-code').textContent())?.trim() ?? ''
  expect(code.length).toBeGreaterThan(40)
  await expect(page.getByTestId('check-code')).toHaveAttribute('href', new RegExp(`/verify#${code}$`))
  return code
}

/** The links of the voters on the organizer's page. */
export const voterLinks = async (page: Page) => {
  const rows = page.getByTestId('voter-link')
  await expect(rows.first()).toBeVisible()
  return rows.evaluateAll((nodes) => nodes.map((n) => (n as HTMLElement).dataset.value as string))
}

/** The vote link of each address from the gate's outbox, read as the mail's text has it. */
export const mailLinks = async (electionId: string, addresses: string[]) => {
  const mails = () =>
    readdirSync(GATE_OUTBOX).map((f) => JSON.parse(readFileSync(join(GATE_OUTBOX, f), 'utf8')) as { to: string[]; text: string })
  const links: string[] = []
  for (const address of addresses) {
    let text = ''
    await expect
      .poll(() => (text = mails().find((m) => m.to[0] === address && m.text.includes(electionId))?.text ?? ''), { timeout: 60_000 })
      .not.toBe('')
    const link = new RegExp(`https?://\\S*/vote/${electionId}\\S*#[0-9a-f]{64}`).exec(text)?.[0]
    expect(link, `the mail to ${address} carries the voter's link`).toBeTruthy()
    links.push(link as string)
  }
  return links
}

/** Closes voting from the organizer's page and waits for the published result. */
export const closeAndWait = async (page: Page, electionId: string) => {
  await page.goto(`/manage/${electionId}`)
  await expect(page.getByTestId('close-voting')).toBeEnabled()
  await page.getByTestId('close-voting').click()
  await page.getByTestId('confirm-close').click()
  await expect(page.getByTestId('state-badge')).toHaveAttribute('data-state', 'finished', { timeout: 300_000 })
}

/** A finished vote's numbers as the page shows them, line by line. */
export interface Expected {
  /** "1 vote", "3 points", "2 approved": each line's value with its unit. */
  values: string[]
  /** Yes/no only: "0 did not approve" per statement. */
  details?: string[]
  /** The line marked as leading, if one is. */
  leader?: string
}

/**
 * The result block of a finished vote: one block, read by the vote's layout, and checked by the
 * page itself, ballot proofs included. The one warning left says they were the counted set's.
 */
export const expectChecked = async (page: Page, layout: Layout, expected: Expected) => {
  await expect(page.getByTestId('result-block')).toHaveCount(1)
  const check = page.getByTestId('result-check')
  await expect(check).toHaveAttribute('data-check', 'checked', { timeout: 150_000 })
  await expect(check).toContainText('Checked by your browser')
  await expect(check.getByTestId('proofs-line')).toHaveAttribute('data-proofs', 'checked')
  await expect(check.getByTestId('check-warning')).toHaveText(/^The proofs of the ballots that count were checked\. Ballots that do not count, .* were not checked again/)
  await expect(check.getByTestId('check-warning-terms')).toHaveText('proofs checked for the counted set only')
  await expect(page.getByTestId('result-block')).toHaveCount(1)
  const result = page.getByTestId('question-result')
  await expect(result).toHaveCount(1)
  await expect(result).toHaveAttribute('data-layout', layout)
  await expect(result).toHaveAttribute('data-consistent', 'true')
  expect(await result.getByTestId('result-bars-value').allTextContents()).toEqual(expected.values)
  expect(await result.getByTestId('result-bars-detail').allTextContents()).toEqual(expected.details ?? [])
  const leaders = result.locator('[data-testid=result-bars-row][data-leader]')
  await expect(leaders).toHaveCount(expected.leader ? 1 : 0)
  if (expected.leader) await expect(leaders).toContainText(expected.leader)
  const text = (await page.locator('body').innerText()).toLowerCase()
  for (const gone of ['not proven', 'stock', 'basic vote']) expect(text, `no "${gone}" text`).not.toContain(gone)
}
