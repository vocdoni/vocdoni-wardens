import { screen } from '@testing-library/react'
import { VerificationError, type ElectionDetail } from '@vocdoni/wardens-sdk'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { Description } from '~api/description'
import type { ResultCheck } from '~api/useResultCheck'
import { renderUi } from '~test/render'
import { ResultsBlock } from './ResultsBlock'

const mocks = vi.hoisted(() => ({
  check: vi.fn(),
  decode: vi.fn(),
  decodeError: null as Error | null,
  tally: ['3', '1'] as string[] | null,
  fields: null as string[] | null,
}))

vi.mock('@vocdoni/wardens-ui', async (original) => ({
  ...(await original<typeof import('@vocdoni/wardens-ui')>()),
  useHub: () => ({ hubUrl: 'http://localhost:8700' }),
}))
vi.mock('~api/hooks', async (original) => ({
  ...(await original<typeof import('~api/hooks')>()),
  useResult: () => ({ data: { tally: mocks.tally, countedCount: 4 }, isError: false }),
  useDecodedTally: (...args: unknown[]) => {
    mocks.decode(...args)
    return { data: undefined, isError: mocks.decodeError !== null, error: mocks.decodeError }
  },
  useFieldTally: () => ({ data: mocks.fields, isLoading: false }),
}))
vi.mock('~api/useResultCheck', () => ({ useResultCheck: (...args: unknown[]) => mocks.check(...args) as ResultCheck | undefined }))

const election = (state: ElectionDetail['state']) =>
  ({ electionId: 'ab'.repeat(32), state, voterCount: 4, paramsHex: '00', params: { eligibility: { type: 'census', size: 5 } } }) as unknown as ElectionDetail

const CHECKED: Extract<ResultCheck, { status: 'done' }>['outcome'] = { kind: 'checked', proofs: true, warnings: [], counted: 4, paramsDigest: 'cd'.repeat(32) }

const done = (outcome: Extract<ResultCheck, { status: 'done' }>['outcome']): ResultCheck => ({ status: 'done', outcome, retry: () => undefined })

describe('ResultsBlock', () => {
  beforeEach(() => {
    mocks.check.mockReset()
    mocks.decode.mockReset()
    mocks.decodeError = null
    mocks.tally = ['3', '1']
    mocks.fields = null
  })

  it('checks a finished vote by itself and says so above the numbers', () => {
    mocks.check.mockReturnValue(done(CHECKED))
    renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(mocks.check).toHaveBeenCalledWith('ab'.repeat(32), ['3', '1'])
    const block = screen.getByTestId('result-block')
    expect(block.firstElementChild?.getAttribute('data-check')).toBe('checked')
    expect(screen.getAllByTestId('raw-value').map((c) => c.textContent)).toEqual(['3', '1'])
  })

  it('without a description, shows the totals unpacked by ballot field when the policy can be read', () => {
    mocks.check.mockReturnValue(done(CHECKED))
    mocks.fields = ['2', '1', '1']
    const { container } = renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(screen.getAllByTestId('raw-value').map((c) => c.textContent)).toEqual(['2', '1', '1'])
    expect(container.textContent).toContain('Field 3')
  })

  it('does not check a vote that is still being counted', () => {
    mocks.tally = null
    mocks.check.mockReturnValue(undefined)
    renderUi(<ResultsBlock election={election('tallying')} description={undefined} />)
    expect(mocks.check).toHaveBeenCalledWith('ab'.repeat(32), undefined)
    expect(screen.queryByTestId('result-check')).toBeNull()
  })

  it('shows the totals the check computed when the published ones differ', () => {
    mocks.check.mockReturnValue(done({ kind: 'differs', tally: ['2', '2'], counted: 4, paramsDigest: null }))
    renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(screen.getAllByTestId('raw-value').map((c) => c.textContent)).toEqual(['2', '2'])
  })

  it('reads the totals with the count the check rebuilt, not the one the service states', () => {
    // The service says 4; the check counted 3: "did not approve" and shares must use 3.
    mocks.check.mockReturnValue(done({ ...CHECKED, counted: 3 }))
    renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(mocks.decode).toHaveBeenLastCalledWith(undefined, ['3', '1'], 3, 'cd'.repeat(32))
    mocks.check.mockReturnValue(done({ kind: 'differs', tally: ['2', '2'], counted: 2, paramsDigest: 'ef'.repeat(32) }))
    renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(mocks.decode).toHaveBeenLastCalledWith(undefined, ['2', '2'], 2, 'ef'.repeat(32))
    mocks.check.mockReturnValue({ status: 'running' })
    renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(mocks.decode).toHaveBeenLastCalledWith(undefined, ['3', '1'], 4, undefined)
  })

  it('withholds the reading of a description whose params are not the checked ones', () => {
    mocks.check.mockReturnValue(done(CHECKED))
    mocks.decodeError = new VerificationError('params_mismatch', 'other params')
    const doc = { metadata: { title: 'Board', access: 'links' }, layout: { kind: 'single' } }
    const description = { status: 'ok', doc } as unknown as Description
    renderUi(<ResultsBlock election={election('finished')} description={description} />)
    expect(screen.getByTestId('params-mismatch').textContent).toMatch(/other settings than the ones this page checked/)
    expect(screen.queryByTestId('question-result')).toBeNull()
    expect(screen.getAllByTestId('raw-value').map((c) => c.textContent)).toEqual(['3', '1'])
  })

  it('carries no caveat about unproven ballots: every ballot is proven', () => {
    mocks.check.mockReturnValue(done(CHECKED))
    const { container } = renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(container.textContent).not.toMatch(/not proven|basic vote|stock/i)
  })
})
