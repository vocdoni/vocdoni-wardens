import { screen } from '@testing-library/react'
import type { LayoutKind, LayoutResult } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import type { BallotView } from '~lib/answers'
import { resultView, TOTALS_DO_NOT_ADD_UP } from '~lib/results'
import { renderUi } from '~test/render'
import { LayoutResultView } from './ResultsBlock'

const ballot = (kind: LayoutKind, extra: Partial<BallotView> = {}): BallotView => ({
  kind,
  options: [
    { title: 'Ana', description: 'Current chair' },
    { title: 'Li', description: '' },
  ],
  blank: false,
  min: 1,
  max: 1,
  ...extra,
})

const view = (kind: LayoutKind, values: bigint[], consistent = true, extra: Partial<BallotView> = {}) => {
  const result: LayoutResult = {
    kind,
    options: values.map((value) => ({ value, share: null, notApproved: kind === 'yesno' ? 4n - value : null })),
    blank: false,
    consistent,
  }
  return resultView(ballot(kind, extra), result, { final: true, counted: 4 })
}

describe('LayoutResultView', () => {
  it('draws a consistent single choice result as bars with shares and a leader', () => {
    renderUi(<LayoutResultView title='Who chairs?' view={view('single', [3n, 1n])} />)
    expect(screen.getByTestId('result-bars')).toBeTruthy()
    expect(screen.getByText('75%')).toBeTruthy()
    expect(screen.getByText('Most votes')).toBeTruthy()
    expect(screen.queryByText(TOTALS_DO_NOT_ADD_UP)).toBeNull()
  })

  it('labels a ranking’s numbers as points and explains the scoring', () => {
    const { container } = renderUi(<LayoutResultView title='Order' view={view('ranked', [3n, 1n], true, { min: 2, max: 2 })} />)
    expect(screen.getAllByTestId('result-bars-value').map((v) => v.textContent)).toEqual(['3 points', '1 point'])
    expect(screen.getByTestId('result-note').textContent).toMatch(/Borda count\), not a runoff/)
    expect(container.textContent).not.toContain('%')
  })

  it('shows a yes/no list as approved and did not approve, never as "No"', () => {
    const { container } = renderUi(<LayoutResultView title='Proposals' view={view('yesno', [3n, 0n], true, { min: 0, max: 2 })} />)
    expect(screen.getAllByTestId('result-bars-value').map((v) => v.textContent)).toEqual(['3 approved', '0 approved'])
    expect(screen.getAllByTestId('result-bars-detail').map((v) => v.textContent)).toEqual(['1 did not approve', '4 did not approve'])
    expect(screen.queryByText('Most votes')).toBeNull()
    expect(container.textContent).not.toMatch(/\bNo\b/)
  })

  it('shows totals that do not add up as exact digits: no bars, no %, no leader', () => {
    const { container } = renderUi(<LayoutResultView title='Who chairs?' view={view('single', [18446744069414584320n, 1n], false)} />)
    expect(screen.getByText(TOTALS_DO_NOT_ADD_UP)).toBeTruthy()
    expect(screen.getAllByTestId('raw-value').map((cell) => cell.textContent)).toEqual(['18446744069414584320', '1'])
    expect(screen.queryByTestId('result-bars')).toBeNull()
    expect(screen.queryByText('Most votes')).toBeNull()
    expect(container.textContent).not.toContain('%')
  })
})
