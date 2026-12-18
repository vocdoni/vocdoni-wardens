import { expect, type Browser, type Page } from '@playwright/test'
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { expectAccessible } from './axe'
import { ELECTIONS_FILE, GATE_OUTBOX } from './env'

export type Mode = 'links' | 'email' | 'open'

/** What the explorer suite reads about each election made here. */
export interface Described {
  mode: Mode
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

/** What each voter picks: the first option of the single choice question, a ranking of three. */
export type Pick = { single: number; ranking: number[] }

export const uniqueTitle = (mode: Mode) => `E2E ${mode} ${new Date().toISOString().slice(11, 19)} ${Math.random().toString(36).slice(2, 6)}`

/** Writes a vote with a single choice question and a ranking, and creates it. Returns its id. */
export const createVote = async (page: Page, mode: Mode, title: string, who: { voters?: number; emails?: string[]; max?: number }) => {
  await page.goto('/new')
  await expect(page.getByTestId('create')).toBeEnabled()
  await page.getByLabel('Title', { exact: true }).fill(title)
  await page.getByRole('textbox', { name: 'Description', exact: true }).fill('Written by the end-to-end test.\nSecond line.')
  const text = (label: string, value: string) => page.getByLabel(label, { exact: true }).fill(value)
  await text('Question 1 title', 'Which colour?')
  await page.getByTestId('add-option').first().click()
  for (const [i, name] of ['Red', 'Green', 'Blue'].entries()) await text(`Question 1, option ${i + 1}`, name)
  await page.getByTestId('add-question').click()
  await text('Question 2 title', 'Put these in order')
  await page.getByTestId('type-ranked').nth(1).click()
  await page.getByTestId('add-option').nth(1).click()
  for (const [i, name] of ['Tea', 'Coffee', 'Water'].entries()) await text(`Question 2, option ${i + 1}`, name)

  await page.getByTestId(`access-${mode}`).getByRole('radio').click()
  if (mode === 'links') await page.getByLabel('How many voters').fill(String(who.voters))
  if (mode === 'email') await page.getByLabel('Voters’ e-mail addresses').fill((who.emails ?? []).join('\n'))
  if (mode === 'open') await page.getByLabel('Most people who may take part').fill(String(who.max))

  await page.getByTestId('create').click()
  await expect(page).toHaveURL(/\/manage\/[0-9a-f]{64}$/, { timeout: 120_000 })
  return /[0-9a-f]{64}$/.exec(page.url())![0]
}

/** A voter in a browser of its own, as a real one would be. */
export const voterPage = async (browser: Browser) => (await browser.newContext({ viewport: { width: 1000, height: 900 } })).newPage()

const answer = async (page: Page, pick: Pick) => {
  const questions = page.getByTestId('question')
  await questions.nth(0).getByTestId('option-card').nth(pick.single).click()
  const ranked = questions.nth(1)
  if (await ranked.getByRole('button', { name: 'Start over' }).isVisible()) await ranked.getByRole('button', { name: 'Start over' }).click()
  for (const i of pick.ranking) await ranked.getByTestId('option-card').nth(i).click()
  await expect(questions.nth(1).getByTestId('question-status')).toContainText('Ready')
}

/** Opens a voter's link, votes and returns the verification code. */
export const vote = async (page: Page, link: string, pick: Pick, axeAs?: string) => {
  await page.goto(link)
  // The vote opens when the guardians are ready, a minute at most; the page waits for it.
  await expect(page.getByTestId('vote-button')).toBeVisible({ timeout: 180_000 })
  await answer(page, pick)
  if (axeAs) await expectAccessible(page, axeAs)
  await page.getByTestId('vote-button').click()
  return sentCode(page)
}

/**
 * Votes and opens the link again at once, while the ballot most likely waits in the hub's queue:
 * the page resumes the wait and shows the ballot stored. Returns the code and the state shown
 * before the visit ended.
 */
export const voteAndComeBack = async (page: Page, link: string, pick: Pick) => {
  await page.goto(link)
  await expect(page.getByTestId('vote-button')).toBeVisible({ timeout: 180_000 })
  await answer(page, pick)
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
export const revote = async (page: Page, pick: Pick) => {
  await page.getByTestId('change-vote').click()
  await expect(page.getByTestId('change-note')).toBeVisible()
  await answer(page, pick)
  await page.getByTestId('vote-button').click()
  const code = await sentCode(page)
  await expect(page.getByTestId('replaced-note')).toBeVisible()
  return code
}

const sentCode = async (page: Page) => {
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

/** The result block of a finished vote: one block, checked by the page itself, with these totals. */
export const expectChecked = async (page: Page, singleTotals: number[]) => {
  await expect(page.getByTestId('result-block')).toHaveCount(1)
  const check = page.getByTestId('result-check')
  await expect(check).toHaveAttribute('data-check', 'checked', { timeout: 150_000 })
  await expect(check).toContainText('Checked by your browser')
  await expect(page.getByTestId('result-block')).toHaveCount(1)
  await expect(page.getByTestId('stock-notice')).toContainText('Ballots are not proven valid')
  const results = page.getByTestId('question-result')
  await expect(results).toHaveCount(2)
  const values = await results.nth(0).getByTestId('result-bars-value').allTextContents()
  expect(values.slice(0, singleTotals.length).map((v) => Number(/\d+/.exec(v)?.[0]))).toEqual(singleTotals)
}
