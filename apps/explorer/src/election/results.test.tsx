import { ChakraProvider } from '@chakra-ui/react'
import { cleanup, render, screen, within } from '@testing-library/react'
import {
  createRuntime,
  decodeTally,
  hexToBytes,
  openMetadata,
  type LayoutKind,
  type LayoutResult,
  type MetadataDocument,
  type WardensRuntime,
} from '@vocdoni/wardens-sdk'
import { system } from '@vocdoni/wardens-ui'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import type { ReactElement } from 'react'
import { MemoryRouter } from 'react-router'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import vectors from '../../../../packages/wardens-sdk-js/test/fixtures/metadata-vectors.json'
import { isMetadataMismatch, type FieldTally, type MetadataState } from '~api/hooks'
import { ElectionHeader } from '~components/election/ElectionHeader'
import { ResultBlock, type ResultBlockProps } from '~components/election/ResultBlock'
import { layoutView, NOT_APPROVED_LABEL, resultMark, shortId, TEXT } from '~election/present'
import type { ElectionDetail, VerificationReport } from '~types/api'

// The protocol's own code, in-process: the document checks and the sum checks are the real ones.
const WASM = resolve(process.cwd(), '../../packages/wardens-sdk-js/dist/wardens_sdk_wasm_bg.wasm')
type Vector = (typeof vectors.metadata)[number]
const vector = (kind: LayoutKind) => vectors.metadata.find((v) => v.layout.kind === kind) as Vector
const BROKEN = '18446744069414584320'
// Bits of a field in each vector's lane, from its policy's packing (checked below against the vector's own lanes).
const BITS: Record<LayoutKind, number> = { single: 2, multiple: 2, ranked: 3, yesno: 2 }

let runtime: WardensRuntime
const docs = {} as Record<LayoutKind, MetadataDocument>
beforeAll(async () => {
  runtime = createRuntime({ inline: true, wasm: new Uint8Array(readFileSync(WASM)) })
  for (const v of vectors.metadata) {
    const kind = v.layout.kind as LayoutKind
    docs[kind] = await openMetadata(hexToBytes(v.docHex), v.paramsHex, hexToBytes(v.policyHex), v.electionId, { runtime })
  }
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
    electionId: vector('single').electionId,
    state: 'finished',
    failure: null,
    start: '2026-12-16T10:00:00Z',
    end: '2026-12-16T11:00:00Z',
    ...over,
  }) as ElectionDetail

const LOADING: FieldTally = { status: 'loading' }
const block = (props: Partial<ResultBlockProps>) => ui(<ResultBlock election={election()} tally={null} fields={LOADING} mark={null} {...props} />)

/** One lane holding `fields`, packed as the vector's policy packs them. */
const lane = (kind: LayoutKind, fields: number[]) => [fields.reduce((acc, v, i) => acc + (BigInt(v) << BigInt(BITS[kind] * i)), 0n).toString()]
const decode = (kind: LayoutKind, fields: number[], counted = 2) => decodeTally(docs[kind], lane(kind, fields), counted, { runtime })
const show = async (kind: LayoutKind, fields: number[], counted = 2, finished = true) =>
  block({
    election: election({ state: finished ? 'finished' : 'tallying' }),
    doc: docs[kind],
    tally: lane(kind, fields),
    result: await decode(kind, fields, counted),
    counted,
  })

describe('the vectors', () => {
  it('pack their fields as this test packs them', () => {
    for (const v of vectors.metadata) {
      const kind = v.layout.kind as LayoutKind
      expect(lane(kind, v.decoded.options.map((o) => o.value))).toEqual(v.tally.map(String))
    }
  })
})

describe('a description that does not open', () => {
  it('a tampered document is a mismatch, and none of its words reach the page', async () => {
    const v = vector('single')
    const tampered = hexToBytes(v.docHex)
    // One letter of the title changed: the bytes are no longer the ones the election id binds.
    tampered[tampered.indexOf('B'.charCodeAt(0))] = 'C'.charCodeAt(0)
    const err = await openMetadata(tampered, v.paramsHex, hexToBytes(v.policyHex), v.electionId, { runtime }).catch((e: unknown) => e)
    expect(isMetadataMismatch(err)).toBe(true)

    const metadata: MetadataState = { status: 'mismatch' }
    const fields: FieldTally = { status: 'unavailable', reason: 'this hub serves no ballot policy for the election' }
    ui(
      <>
        <ElectionHeader election={election()} metadata={metadata} />
        <ResultBlock election={election()} tally={v.tally.map(String)} fields={fields} mark={null} />
      </>
    )
    expect(screen.getByTestId('election-title').textContent).toBe(`Election ${shortId(v.electionId)}`)
    expect(screen.getByText(TEXT.mismatch)).toBeTruthy()
    expect(screen.getByText('Lane 0')).toBeTruthy()
    expect(screen.queryByTestId('layout-result')).toBeNull()
    expect(screen.queryByTestId('election-description')).toBeNull()
    for (const word of ['Board', 'Ana', 'Ben', 'Pick one']) expect(document.body.textContent).not.toContain(word)
  })

  it('a description of another ballot mode does not open', async () => {
    // The yes/no document under the single-choice election's params and policy.
    const single = vector('single')
    const err = await openMetadata(hexToBytes(vector('yesno').docHex), single.paramsHex, hexToBytes(single.policyHex), single.electionId, {
      runtime,
    }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(Error)
  })

  it('a description that opens names the election, its layout and who wrote it', () => {
    ui(<ElectionHeader election={election()} metadata={{ status: 'ok', doc: docs.single }} />)
    expect(screen.getByTestId('election-title').textContent).toBe(docs.single.metadata.title)
    expect(screen.getByTestId('election-layout').textContent).toContain('Single choice')
    const description = screen.getByTestId('election-description')
    // Plain text with its line break kept: never markup.
    expect(description.textContent).toContain('Pick one.\nOr several.')
    expect(description.querySelector('a')).toBeNull()
    expect(screen.getByTestId('description-source').textContent).toContain(TEXT.organizer)
  })
})

describe('the result block per layout', () => {
  it('single: votes and shares per option, the blank vote last, a leader only when unique', async () => {
    await show('single', [0, 2, 1], 3)
    expect(screen.getAllByTestId('result-block')).toHaveLength(1)
    const result = screen.getByTestId('layout-result')
    expect(result.dataset.kind).toBe('single')
    expect(within(result).getByTestId('layout-rule').textContent).toBe('One choice, or a blank vote')
    expect(within(result).getAllByTestId('result-bars-row').map((r) => r.textContent)).toEqual(
      ['Ana', 'Ben', 'Blank vote'].map((label) => expect.stringMatching(new RegExp(`^${label}`)))
    )
    expect(within(result).getAllByTestId('result-bars-share').map((n) => n.textContent)).toEqual(['0%', '67%', '33%'])
    expect(within(result).getAllByTestId('result-bars-leader')).toHaveLength(1)
    expect(within(result).getByTestId('layout-outcome').textContent).toBe('Most votes: Ben, with 2 votes.')
    expect(screen.getByTestId('counted-line').textContent).toContain('3 ballots')
  })

  it('single: the blank vote never leads, and a tie is called a tie', async () => {
    const view = layoutView(docs.single, await decode('single', [1, 1, 0]), true)
    expect(view.outcome).toBe('Tie for the most votes: Ana and Ben, with 1 vote each.')
    expect(view.rows.some((r) => r.leader)).toBe(false)
    const blank = layoutView(docs.single, await decode('single', [0, 0, 2]), true)
    expect(blank.rows.find((r) => r.label === 'Blank vote')?.leader).toBe(false)
  })

  it('multiple: shares are of the ballots, and the empty ballots are not claimed', async () => {
    await show('multiple', [2, 0, 1])
    const result = screen.getByTestId('layout-result')
    expect(within(result).getByTestId('layout-rule').textContent).toBe('Pick up to 2')
    expect(within(result).getAllByTestId('result-bars-share').map((n) => n.textContent)).toEqual(['100%', '0%', '50%'])
    expect(result.textContent).toContain('How many ballots picked none is not known')
    expect(result.textContent).not.toMatch(/blank/i)
  })

  it('ranked: Borda points best first, never votes or percentages, and says it is no runoff', async () => {
    await show('ranked', [1, 4, 1])
    const result = screen.getByTestId('layout-result')
    expect(within(result).queryByTestId('result-bars-share')).toBeNull()
    expect(result.textContent).not.toContain('%')
    expect(within(result).getAllByTestId('result-bars-value').map((n) => n.textContent)).toEqual(['4 points', '1 point', '1 point'])
    expect(within(result).getAllByTestId('result-bars-row')[0].dataset.leader).toBe('true')
    expect(within(result).getByTestId('result-bars-leader').textContent).toBe('Most points')
    const help = within(result).getByTestId('points-help')
    expect(help.textContent).toContain('First choice gets 2 points, the next one point fewer, last gets 0; more points = more preferred')
    expect(help.textContent).toContain('Borda count: it is not an instant-runoff or a Condorcet result')
    // Before the bars, not a footnote after them.
    expect(help.compareDocumentPosition(within(result).getByTestId('result-bars')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(within(result).getByTestId('layout-outcome').textContent).toBe('Most points: Y, with 4 points.')
  })

  it('yesno: approved and "did not approve" per statement, never "No"', async () => {
    await show('yesno', [1, 0, 0, 2])
    const result = screen.getByTestId('layout-result')
    expect(within(result).getByTestId('layout-rule').textContent).toBe('Approve any of 4 statements')
    expect(within(result).getAllByTestId('statement-yes').map((n) => n.textContent)).toEqual(['1', '0', '0', '2'])
    expect(within(result).getAllByTestId('statement-not-approved').map((n) => n.textContent)).toEqual(['1', '2', '2', '0'])
    expect(within(result).getAllByTestId('statement-share').map((n) => n.textContent)).toEqual(['50%', '0%', '0%', '100%'])
    expect(within(result).getAllByRole('columnheader').map((h) => h.textContent)).toContain(NOT_APPROVED_LABEL)
    expect(within(result).queryByText(/^No$/)).toBeNull()
    expect(within(result).queryAllByRole('columnheader').some((h) => /\bno\b/i.test(h.textContent ?? ''))).toBe(false)
    expect(within(result).queryByTestId('layout-outcome')).toBeNull()
    expect(within(result).getByTestId('not-approved-help').textContent).toContain('does not tell a rejection from a blank')
  })

  it('yesno: a group size splits the statements into tables, as a presentation only', async () => {
    const doc = { ...docs.yesno, layout: { ...docs.yesno.layout, groupSize: 2 } }
    block({ doc, tally: lane('yesno', [1, 0, 0, 2]), result: await decode('yesno', [1, 0, 0, 2]), counted: 2 })
    const tables = within(screen.getByTestId('statements')).getAllByRole('table')
    expect(tables).toHaveLength(2)
    expect(tables[0].getAttribute('aria-label')).toContain('statements 1 to 2')
    expect(screen.getAllByTestId('statement')).toHaveLength(4)
  })

  it('names no leader before the election has finished', async () => {
    const result = await decode('single', [0, 2, 0])
    expect(layoutView(docs.single, result, false).rows.some((r) => r.leader)).toBe(false)
    expect(layoutView(docs.single, result, false).outcome).toBeUndefined()
    expect(layoutView(docs.single, result, true).rows[1].leader).toBe(true)
  })

  it('totals that do not add up are listed exactly: no bars, no percentages, no leader', async () => {
    // Three ballots' worth of votes for two counted ballots: the sum check fails.
    const result = await decode('single', [1, 1, 1])
    expect(result.consistent).toBe(false)
    block({ doc: docs.single, tally: lane('single', [1, 1, 1]), result, counted: 2 })
    const shown = screen.getByTestId('layout-result')
    expect(shown.dataset.consistent).toBe('false')
    expect(within(shown).getByText(TEXT.inconsistent)).toBeTruthy()
    expect(within(shown).getAllByTestId('raw-total').map((n) => n.textContent)).toEqual(['1', '1', '1'])
    expect(within(shown).queryByTestId('result-bars')).toBeNull()
    expect(shown.textContent).not.toContain('%')
  })

  it('a total above 2^53 keeps its own digits', () => {
    const broken: LayoutResult = {
      kind: 'single',
      blank: true,
      consistent: false,
      options: [BigInt(BROKEN), 1n, 0n].map((value) => ({ value, share: null, notApproved: null })),
    }
    const view = layoutView(docs.single, broken, true)
    // A number would have rounded them to 18446744069414584000.
    expect(view.raw.map((r) => r.value)).toEqual([BROKEN, '1', '0'])
    expect(view.rows).toEqual([])
  })

  it('a result of another layout than the document is never drawn as it', async () => {
    const view = layoutView(docs.yesno, { ...(await decode('yesno', [1, 0, 0, 2])), kind: 'single' }, true)
    expect(view.consistent).toBe(false)
    expect(view.statements).toEqual([])
  })
})

describe('what the result block says around the totals', () => {
  it('says in one box what was checked: the count, and that each ballot carries a proof', () => {
    block({ tally: ['4', '3'], mark: 'checked', proofsChecked: true, fields: { status: 'unavailable', reason: 'x' } })
    const box = screen.getByTestId('result-trust')
    expect(within(box).getByTestId('trust-short').textContent).toBe('In short: the count adds up, and every ballot carries a proof that it followed the rules.')
    expect(within(box).getByTestId('result-mark').textContent).toContain(`Results ${TEXT.checked}.`)
    expect(within(box).getByTestId('ballots-proven').textContent).toContain('Every ballot proves that it follows the ballot rules')
    expect(within(box).getByTestId('ballots-proven').textContent).toContain('proofs checked here')
    expect(within(box).getByTestId('ballots-proven').dataset.tone).toBe('good')
    expect(document.body.textContent).not.toMatch(/stock|not proven/i)
  })

  it('withholds a checked reading when the description is of other params than the check', () => {
    block({ tally: ['4', '3'], mark: 'checked', doc: docs.single, paramsMismatch: true, fields: { status: 'unavailable', reason: 'x' } })
    expect(screen.getByTestId('params-mismatch').textContent).toContain('other election settings than the ones your browser checked')
    expect(screen.queryByTestId('layout-result')).toBeNull()
    expect(screen.getByTestId('raw-fields')).toBeTruthy()
  })

  it('states the ballot proofs in the good tone only after this browser checked them', () => {
    for (const mark of ['checked', null] as const) {
      cleanup()
      block({ tally: ['4', '3'], mark, fields: { status: 'unavailable', reason: 'x' } })
      const row = screen.getByTestId('ballots-proven')
      expect(row.dataset.tone).toBe('neutral')
      expect(row.textContent).toContain('carries a proof, not checked here')
    }
    expect(screen.getByTestId('trust-short').textContent).toBe('In short: the count is not checked yet.')
    cleanup()
    block({ tally: ['4', '3'], mark: 'checked', fields: { status: 'unavailable', reason: 'x' } })
    expect(screen.getByTestId('trust-short').textContent).toBe('In short: the count adds up. The ballot proofs were not checked in this browser.')
  })

  it('has no results to show before the end, and no ballot-validity warning', () => {
    block({})
    expect(screen.getByText('No results yet')).toBeTruthy()
    expect(document.body.textContent).not.toMatch(/stock|not proven/i)
  })

  it('an open poll says so', () => {
    block({ doc: { ...docs.single, metadata: { ...docs.single.metadata, access: 'open' } }, tally: null })
    expect(screen.getByText(/Open poll/)).toBeTruthy()
  })

  it('marks a browser check, and words a self-consistency pass neutrally', () => {
    const fields: FieldTally = { status: 'unavailable', reason: 'x' }
    const { unmount } = block({ tally: ['4', '3'], mark: 'checked', fields })
    expect(screen.getByTestId('result-mark').textContent).toContain(TEXT.checked)
    expect(screen.queryByText(/not checked yet/)).toBeNull()
    unmount()
    block({ tally: ['4', '3'], mark: 'self', fields })
    const mark = screen.getByTestId('result-mark').textContent ?? ''
    expect(mark).toContain(TEXT.self)
    expect(mark).not.toMatch(/verified|checked by your browser/i)
  })

  it('says when the hub reported other totals than the check computed', () => {
    block({ tally: ['4', '3'], mark: 'checked', differs: true, fields: { status: 'unavailable', reason: 'x' } })
    expect(screen.getByText('The hub reported other totals')).toBeTruthy()
    expect(screen.getAllByTestId('tally-value').map((n) => n.dataset.value)).toEqual(['4', '3'])
  })

  it('without a check the totals are the hub’s word, decoded from the lanes', () => {
    const fields: FieldTally = {
      status: 'decoded',
      fields: ['76861433640456465', '3'],
      authenticated: false,
      policy: { packing: { bits: 60, slots: 1, lanes: 2 } } as never,
    }
    block({ tally: ['76861433640456465', '3'], fields })
    expect(screen.getByTestId('result-block').textContent).toContain('Reported by the hub, not checked yet')
    expect(screen.getByTestId('count-unchecked').textContent).toMatch(/not checked yet/i)
    expect(screen.queryByTestId('result-mark')).toBeNull()
    expect(screen.getByLabelText('Tally reported by the hub').dataset.tallyUnit).toBe('field')
    expect(screen.getAllByTestId('tally-value')[0].dataset.value).toBe('76861433640456465')
    expect(screen.getByTestId('tally-decoded').dataset.authenticated).toBe('false')
  })

  it('lanes it cannot decode are named as lanes', () => {
    block({ tally: ['1702', '1298'], fields: { status: 'unavailable', reason: 'this hub serves no ballot policy for the election' } })
    expect(screen.getByTestId('tally-undecoded').textContent).toContain('this hub serves no ballot policy for the election')
    expect(screen.getByLabelText('Packed lanes reported by the hub').dataset.tallyUnit).toBe('lane')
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
