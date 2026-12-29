import type { LayoutKind, LayoutResult } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import type { BallotView } from './answers'
import { fieldRows, resultView, shortName } from './results'

const ballot = (kind: LayoutKind, extra: Partial<BallotView> = {}): BallotView => ({
  kind,
  options: ['A', 'B', 'C'].map((title) => ({ title, description: title === 'A' ? 'About A' : '' })),
  blank: false,
  min: 1,
  max: 1,
  ...extra,
})

const result = (kind: LayoutKind, values: bigint[], extra: Partial<LayoutResult> = {}, counted?: bigint): LayoutResult => ({
  kind,
  options: values.map((value) => ({ value, share: null, notApproved: counted === undefined ? null : counted - value })),
  blank: false,
  consistent: true,
  ...extra,
})

describe('resultView', () => {
  const single = ballot('single', { options: ballot('single').options.slice(0, 2), blank: true })

  it('single: labels options and the blank vote on a line of its own, and marks the one leader of a final result', () => {
    const view = resultView(single, result('single', [3n, 1n, 5n], { blank: true }), { final: true, counted: 9 })
    expect(view.rows.map((r) => [r.label, r.value, r.leader])).toEqual([
      ['A', 3, true],
      ['B', 1, undefined],
      ['Blank vote', 5, undefined],
    ])
    expect(view.rows[0].description).toBe('About A')
    expect(view).toMatchObject({ kind: 'single', consistent: true, showShares: true, leaderLabel: 'Most votes', unit: { one: 'vote', many: 'votes' } })
    expect(view.total).toBeUndefined()
    expect(view.note).toBeUndefined()
  })

  it('marks no leader on a tie, while voting is open, or with no votes', () => {
    const leaders = (values: bigint[], final: boolean) =>
      resultView(single, result('single', values, { blank: true }), { final, counted: 4 }).rows.filter((r) => r.leader).length
    expect(leaders([2n, 2n, 0n], true)).toBe(0)
    expect(leaders([3n, 1n, 0n], false)).toBe(0)
    expect(leaders([0n, 0n, 0n], true)).toBe(0)
  })

  it('ranked: points per option, labelled as points, without shares, and says it is not a runoff', () => {
    const view = resultView(ballot('ranked', { min: 3, max: 3 }), result('ranked', [5n, 3n, 1n]), { final: true, counted: 3 })
    expect(view).toMatchObject({ showShares: false, leaderLabel: 'Most points', unit: { one: 'point', many: 'points' } })
    expect(view.rows.map((r) => [r.value, r.leader])).toEqual([[5, true], [3, undefined], [1, undefined]])
    expect(view.note).toMatch(/scored by points \(a Borda count\), not a runoff/)
    expect(view.note).toMatch(/Points are not votes/)
  })

  it('multiple: counts as a share of the ballots, and says that empty ballots cannot be shown', () => {
    const counts = result('multiple', [3n, 2n, 0n])
    const view = resultView(ballot('multiple', { min: 1, max: 2 }), counts, { final: true, counted: 3 })
    expect(view).toMatchObject({ showShares: true, total: 3, unit: { one: 'vote', many: 'votes' } })
    expect(view.note).toMatch(/percentages are of the ballots/)
    expect(view.note).not.toMatch(/select none/)
    expect(resultView(ballot('multiple', { min: 0, max: 2 }), counts, { final: true, counted: 3 }).note).toMatch(
      /could select none; the count cannot show how many did/
    )
  })

  it('yesno: approved and did not approve per statement, never a "No" and never a leader', () => {
    const view = resultView(ballot('yesno', { min: 0, max: 3 }), result('yesno', [4n, 1n, 0n], {}, 5n), { final: true, counted: 5 })
    expect(view).toMatchObject({ showShares: true, total: 5, unit: { one: 'approved', many: 'approved' }, rowLabel: 'Statement' })
    expect(view.rows.map((r) => [r.label, r.value, r.detail, r.leader])).toEqual([
      ['A', 4, '1 did not approve', undefined],
      ['B', 1, '4 did not approve', undefined],
      ['C', 0, '5 did not approve', undefined],
    ])
    expect(view.note).toMatch(/cannot tell a “no” from a blank/)
    expect(JSON.stringify(view.rows)).not.toMatch(/\bNo\b/)
  })

  it('gives an inconsistent result no bars, no leader, no note and its exact digits', () => {
    const huge = 18446744069414584320n
    const view = resultView(single, result('single', [huge, 1n, 0n], { blank: true, consistent: false }), { final: true, counted: 2 })
    expect(view.consistent).toBe(false)
    expect(view.rows).toEqual([])
    expect(view.note).toBeUndefined()
    expect(view.raw).toEqual([
      { label: 'A', value: '18446744069414584320' },
      { label: 'B', value: '1' },
      { label: 'Blank vote', value: '0' },
    ])
  })
})

describe('without a description', () => {
  it('names fields by position and the election by its short id', () => {
    expect(fieldRows(['4', '18446744069414584320'])).toEqual([
      { label: 'Field 1', value: '4' },
      { label: 'Field 2', value: '18446744069414584320' },
    ])
    expect(fieldRows(['7'], 'Published number')).toEqual([{ label: 'Published number 1', value: '7' }])
    expect(shortName('3fa9c1d2'.padEnd(64, '0'))).toBe('Election 3fa9c1d2')
  })
})
