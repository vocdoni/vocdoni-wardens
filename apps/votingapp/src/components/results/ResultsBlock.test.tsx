import { screen } from '@testing-library/react'
import type { ElectionDetail } from '@vocdoni/wardens-sdk'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { ResultCheck } from '~api/useResultCheck'
import { BASIC_VOTE, NOT_PROVEN } from '~lib/results'
import { renderUi } from '~test/render'
import { ResultsBlock } from './ResultsBlock'

const mocks = vi.hoisted(() => ({ check: vi.fn(), tally: ['3', '1'] as string[] | null }))

vi.mock('@vocdoni/wardens-ui', async (original) => ({
  ...(await original<typeof import('@vocdoni/wardens-ui')>()),
  useHub: () => ({ hubUrl: 'http://localhost:8700' }),
}))
vi.mock('~api/hooks', async (original) => ({
  ...(await original<typeof import('~api/hooks')>()),
  useResult: () => ({ data: { tally: mocks.tally, countedCount: 4 }, isError: false }),
  useDecodedTally: () => ({ data: undefined, isError: false }),
}))
vi.mock('~api/useResultCheck', () => ({ useResultCheck: (...args: unknown[]) => mocks.check(...args) as ResultCheck | undefined }))

const election = (state: ElectionDetail['state'], verified = false) =>
  ({ electionId: 'ab'.repeat(32), state, verified, voterCount: 4, paramsHex: '00', params: { eligibility: { type: 'census', size: 5 } } }) as unknown as ElectionDetail

const done = (outcome: Extract<ResultCheck, { status: 'done' }>['outcome']): ResultCheck => ({ status: 'done', outcome, retry: () => undefined })

describe('ResultsBlock', () => {
  beforeEach(() => {
    mocks.check.mockReset()
    mocks.tally = ['3', '1']
  })

  it('checks a finished vote by itself and says so above the numbers', () => {
    mocks.check.mockReturnValue(done({ kind: 'checked' }))
    renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(mocks.check).toHaveBeenCalledWith('ab'.repeat(32), ['3', '1'])
    const block = screen.getByTestId('result-block')
    expect(block.firstElementChild?.getAttribute('data-check')).toBe('checked')
    expect(screen.getAllByTestId('raw-value').map((c) => c.textContent)).toEqual(['3', '1'])
  })

  it('does not check a vote that is still being counted', () => {
    mocks.tally = null
    mocks.check.mockReturnValue(undefined)
    renderUi(<ResultsBlock election={election('tallying')} description={undefined} />)
    expect(mocks.check).toHaveBeenCalledWith('ab'.repeat(32), undefined)
    expect(screen.queryByTestId('result-check')).toBeNull()
  })

  it('shows the totals the check computed when the published ones differ', () => {
    mocks.check.mockReturnValue(done({ kind: 'differs', tally: ['2', '2'] }))
    renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    expect(screen.getAllByTestId('raw-value').map((c) => c.textContent)).toEqual(['2', '2'])
  })

  it('explains the stock caveat in plain words before the exact sentence, and keeps both', () => {
    mocks.check.mockReturnValue(done({ kind: 'checked' }))
    const { container } = renderUi(<ResultsBlock election={election('finished')} description={undefined} />)
    const text = container.textContent ?? ''
    expect(screen.getByTestId('stock-notice').textContent).toBe(NOT_PROVEN)
    expect(text.indexOf(BASIC_VOTE)).toBeGreaterThan(-1)
    expect(text.indexOf(BASIC_VOTE)).toBeLessThan(text.indexOf(NOT_PROVEN))
    expect(BASIC_VOTE).toMatch(/informal decisions.*does not stop a voter with technical skills from cheating/)
  })

  it('has no stock caveat in a verified election', () => {
    mocks.check.mockReturnValue(done({ kind: 'checked' }))
    renderUi(<ResultsBlock election={election('finished', true)} description={undefined} />)
    expect(screen.queryByTestId('stock-notice')).toBeNull()
  })
})
