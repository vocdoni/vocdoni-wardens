import { ChakraProvider } from '@chakra-ui/react'
import { render, screen, within } from '@testing-library/react'
import { createRuntime, decodeTally, hexToBytes, openMetadata, type MetadataDocument, type WardensRuntime } from '@vocdoni/wardens-sdk'
import { system } from '@vocdoni/wardens-ui'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import type { ReactElement } from 'react'
import { MemoryRouter } from 'react-router'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import vectors from '../../../../packages/wardens-sdk-js/test/fixtures/metadata-vectors.json'
import { isMetadataMismatch, type MetadataState } from '~api/hooks'
import { ElectionHeader } from '~components/election/ElectionHeader'
import { ResultBlock, type ResultBlockProps } from '~components/election/ResultBlock'
import { questionViews, resultMark, shortId, TEXT } from '~election/present'
import type { ElectionDetail, VerificationReport } from '~types/api'

// The protocol's own code, in-process: the document checks and the sum checks are the real ones.
const WASM = resolve(process.cwd(), '../../packages/wardens-sdk-js/dist/wardens_sdk_wasm_bg.wasm')
const { docHex, paramsHex, electionId } = vectors.metadata
const BROKEN = 18446744069414584320n

let runtime: WardensRuntime
let doc: MetadataDocument
beforeAll(async () => {
  runtime = createRuntime({ inline: true, wasm: new Uint8Array(readFileSync(WASM)) })
  doc = await openMetadata(hexToBytes(docHex), paramsHex, electionId, { runtime })
})
afterAll(() => runtime.destroy())

const ui = (node: ReactElement) =>
  render(
    <ChakraProvider value={system}>
      <MemoryRouter>{node}</MemoryRouter>
    </ChakraProvider>
  )

const election = (over: Partial<ElectionDetail> = {}) =>
  ({
    electionId,
    state: 'finished',
    failure: null,
    verified: false,
    start: '2026-12-16T10:00:00Z',
    end: '2026-12-16T11:00:00Z',
    ...over,
  }) as ElectionDetail

const block = (props: Partial<ResultBlockProps>) =>
  ui(<ResultBlock election={election()} tally={null} fields={{ status: 'plain' }} mark={null} {...props} />)

const decode = (tally: (bigint | number)[], counted = 2) =>
  decodeTally(
    doc,
    paramsHex,
    tally.map((v) => BigInt(v)),
    counted,
    { runtime }
  )

describe('a description that does not open', () => {
  it('a tampered document is a mismatch, and none of its words reach the page', async () => {
    const tampered = hexToBytes(docHex)
    // One letter of the title changed: the bytes are no longer the ones the election id binds.
    tampered[tampered.indexOf('B'.charCodeAt(0))] = 'C'.charCodeAt(0)
    const err = await openMetadata(tampered, paramsHex, electionId, { runtime }).catch((e: unknown) => e)
    expect(isMetadataMismatch(err)).toBe(true)

    const metadata: MetadataState = { status: 'mismatch' }
    ui(
      <>
        <ElectionHeader election={election()} metadata={metadata} />
        <ResultBlock election={election()} tally={vectors.metadata.tally.map(String)} fields={{ status: 'plain' }} mark={null} />
      </>
    )
    expect(screen.getByTestId('election-title').textContent).toBe(`Election ${shortId(electionId)}`)
    expect(screen.getByText(TEXT.mismatch)).toBeTruthy()
    expect(screen.getByText('Field 0')).toBeTruthy()
    expect(screen.getByText('Field 8')).toBeTruthy()
    expect(screen.queryByTestId('question')).toBeNull()
    expect(screen.queryByTestId('election-description')).toBeNull()
    for (const word of ['Board', 'Chair', 'Ana', 'Ben', 'Pick the board']) expect(document.body.textContent).not.toContain(word)
  })

  it('a description that opens names the election and says who wrote it', () => {
    ui(<ElectionHeader election={election()} metadata={{ status: 'ok', doc }} />)
    expect(screen.getByTestId('election-title').textContent).toBe(doc.metadata.title)
    const description = screen.getByTestId('election-description')
    // Plain text with its line break kept: never markup.
    expect(description.textContent).toContain('Pick the board.\nTwo questions.')
    expect(description.querySelector('a')).toBeNull()
    expect(screen.getByTestId('description-source').textContent).toContain(TEXT.organizer)
    expect(screen.getByTestId('description-source').textContent).toContain(TEXT.rules)
  })

  it('a verified election does not carry the stock sentence about ballot rules', () => {
    ui(<ElectionHeader election={election({ verified: true })} metadata={{ status: 'ok', doc }} />)
    expect(screen.getByTestId('description-source').textContent).not.toContain(TEXT.rules)
  })
})

describe('the result block', () => {
  it('draws each question once, with names, votes, shares and a leader only when it is unique', async () => {
    const tally = [2, 0, 0, 1, 1, 0, 4, 2, 0]
    block({ metadata: doc.metadata, tally: tally.map(String), results: await decode(tally), counted: 2 })
    expect(screen.getAllByTestId('result-block')).toHaveLength(1)
    const [chair, projects, ranking] = screen.getAllByTestId('question')
    expect(within(chair).getByText('Ana')).toBeTruthy()
    expect(within(chair).getByText('Blank vote')).toBeTruthy()
    expect(within(chair).getAllByTestId('result-bars-share').map((n) => n.textContent)).toEqual(['100%', '0%', '0%'])
    expect(within(chair).getAllByTestId('result-bars-leader')).toHaveLength(1)
    // A tie has no leader, and a multiple-choice share is of the ballots counted.
    expect(within(projects).queryByTestId('result-bars-leader')).toBeNull()
    expect(within(projects).getAllByTestId('result-bars-share').map((n) => n.textContent)).toEqual(['50%', '50%', '0%'])
    // A ranking is in points: never votes, never a percentage.
    expect(within(ranking).queryByTestId('result-bars-share')).toBeNull()
    expect(ranking.textContent).not.toContain('%')
    expect(within(ranking).getAllByTestId('result-bars-value')[0].textContent).toBe('4 points')
    expect(within(ranking).getByTestId('points-help').textContent).toContain('points, not votes')
    expect(within(ranking).getByTestId('result-bars-leader').textContent).toBe('Most points')
    expect(screen.getByTestId('counted-line').textContent).toContain('2 ballots')
  })

  it('lists a ranking by points, best first, and explains points in the question header', async () => {
    const tally = [2, 0, 0, 1, 1, 0, 1, 4, 1]
    block({ metadata: doc.metadata, tally: tally.map(String), results: await decode(tally), counted: 2 })
    const ranking = screen.getAllByTestId('question')[2]
    expect(within(ranking).getAllByTestId('result-bars-value').map((n) => n.textContent)).toEqual(['4 points', '1 point', '1 point'])
    expect(within(ranking).getAllByTestId('result-bars-row')[0].dataset.leader).toBe('true')
    const help = within(ranking).getByTestId('points-help')
    expect(help.textContent).toContain('First choice gets 2 points, the next one point fewer, last gets 0; more points = more preferred')
    // In the header: before the bars, not a footnote after them.
    expect(help.compareDocumentPosition(within(ranking).getByTestId('result-bars')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(ranking).getByTestId('question-outcome').textContent).toMatch(/^Most points: .+, with 4 points\.$/)
  })

  it('says who has the most in a sentence, and calls a tie a tie', async () => {
    const tally = [2, 0, 0, 1, 1, 0, 4, 2, 0]
    const results = await decode(tally)
    const views = questionViews(doc.metadata, results, true)
    expect(views[0].outcome).toBe('Most votes: Ana, with 2 votes.')
    expect(views[1].outcome).toMatch(/^Tie for the most votes: .+ and .+, with 1 vote each\.$/)
    expect(questionViews(doc.metadata, results, false).map((v) => v.outcome)).toEqual([undefined, undefined, undefined])
  })

  it('says in one box what was checked and what was not', () => {
    const { unmount } = block({ tally: ['4', '3'], mark: 'checked' })
    const box = screen.getByTestId('result-trust')
    expect(within(box).getByTestId('trust-short').textContent).toBe('In short: the count adds up, but nothing proves that each ballot followed the rules.')
    expect(within(box).getByTestId('result-mark').textContent).toContain(`Results ${TEXT.checked}.`)
    expect(within(box).getByTestId('ballots-unproven').textContent).toContain(TEXT.stock)
    // One copy of the stock sentence, in the box.
    expect(screen.getAllByText(TEXT.stock)).toHaveLength(1)
    unmount()
    block({ election: election({ verified: true }), tally: ['4', '3'], mark: 'checked' })
    expect(screen.getByTestId('trust-short').textContent).toBe('In short: the count adds up, and every ballot carries a proof that it followed the rules.')
    expect(screen.queryByTestId('ballots-unproven')).toBeNull()
  })

  it('names no leader before the election has finished', async () => {
    const tally = [2, 0, 0, 1, 1, 0, 4, 2, 0]
    const results = await decode(tally)
    expect(questionViews(doc.metadata, results, false).flatMap((q) => q.rows).some((r) => r.leader)).toBe(false)
    expect(questionViews(doc.metadata, results, true)[0].rows[0].leader).toBe(true)
  })

  it('totals that do not add up are listed exactly: no bars, no percentages, no leader', async () => {
    const tally = [BROKEN, 1n, 0n, 1n, 1n, 0n, 3n, 3n, 0n]
    const results = await decode(tally)
    expect(results[0].consistent).toBe(false)
    expect(results[1].consistent).toBe(true)
    block({ metadata: doc.metadata, tally: tally.map(String), results, counted: 2 })
    const [chair, projects] = screen.getAllByTestId('question')
    expect(chair.dataset.consistent).toBe('false')
    expect(within(chair).getByText(TEXT.inconsistent)).toBeTruthy()
    // The bigint's own digits: a number would have rounded them to 18446744069414584000.
    expect(within(chair).getAllByTestId('raw-total').map((n) => n.textContent)).toEqual(['18446744069414584320', '1', '0'])
    expect(within(chair).queryByTestId('result-bars')).toBeNull()
    expect(within(chair).queryByTestId('result-bars-leader')).toBeNull()
    expect(chair.textContent).not.toContain('%')
    expect(questionViews(doc.metadata, results, true)[0].rows).toEqual([])
    // The other questions still add up and are drawn as usual.
    expect(within(projects).getByTestId('result-bars')).toBeTruthy()
  })

  it('a stock election always carries the notice, with or without totals, and a verified one never', () => {
    const { unmount } = block({})
    expect(screen.getByText(TEXT.stock)).toBeTruthy()
    expect(screen.getByText('No results yet')).toBeTruthy()
    unmount()
    block({ tally: ['4', '3'] })
    expect(screen.getByText(TEXT.stock)).toBeTruthy()
  })

  it('a verified election has no stock notice', () => {
    block({ election: election({ verified: true }), tally: ['4', '3'] })
    expect(screen.queryByText(TEXT.stock)).toBeNull()
  })

  it('an open poll says so', () => {
    block({ metadata: { ...doc.metadata, access: 'open' }, tally: null })
    expect(screen.getByText(/Open poll/)).toBeTruthy()
  })

  it('marks a browser check, and words a self-consistency pass neutrally', () => {
    const { unmount } = block({ tally: ['4', '3'], mark: 'checked' })
    expect(screen.getByTestId('result-mark').textContent).toContain(TEXT.checked)
    expect(screen.getByLabelText('Tally computed by the check')).toBeTruthy()
    expect(screen.queryByText(/not checked yet/)).toBeNull()
    unmount()
    block({ tally: ['4', '3'], mark: 'self' })
    const mark = screen.getByTestId('result-mark').textContent ?? ''
    expect(mark).toContain(TEXT.self)
    expect(mark).not.toMatch(/verified|checked by your browser/i)
  })

  it('says when the hub reported other totals than the check computed', () => {
    block({ tally: ['4', '3'], mark: 'checked', differs: true })
    expect(screen.getByText('The hub reported other totals')).toBeTruthy()
    expect(screen.getAllByTestId('tally-value').map((n) => n.dataset.value)).toEqual(['4', '3'])
  })

  it('without a check the totals are the hub’s word', () => {
    block({ tally: ['76861433640456465', '3'] })
    expect(screen.getByTestId('result-block').textContent).toContain('Reported by the hub, not checked yet')
    expect(screen.getByTestId('count-unchecked').textContent).toMatch(/not checked yet/i)
    expect(screen.queryByTestId('result-mark')).toBeNull()
    expect(screen.getAllByTestId('tally-value')[0].dataset.value).toBe('76861433640456465')
  })
})

describe('the mark a report earns', () => {
  const report = (over: Partial<VerificationReport>) =>
    ({ verdict: 'verified', state: 'finished', tally: ['1'], trustSource: 'user', ...over }) as VerificationReport
  it('is "checked" only for a passed check against a trusted list', () => {
    expect(resultMark(undefined)).toBeNull()
    expect(resultMark(report({}))).toBe('checked')
    expect(resultMark(report({ trustSource: 'config' }))).toBe('checked')
    expect(resultMark(report({ trustSource: 'hub' }))).toBe('self')
    expect(resultMark(report({ verdict: 'refuted' }))).toBeNull()
    expect(resultMark(report({ verdict: 'incomplete' }))).toBeNull()
    expect(resultMark(report({ state: 'failed_inconsistent', tally: null }))).toBeNull()
  })
})
