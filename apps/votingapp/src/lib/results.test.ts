import type { ElectionMetadata, QuestionResult } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { fieldRows, questionViews, shortName } from './results'

const meta = (questions: ElectionMetadata['questions']): ElectionMetadata => ({
  v: 1,
  salt: '00'.repeat(16),
  title: 'T',
  description: '',
  questions,
  access: 'links',
})

const options = (...titles: string[]) => titles.map((title) => ({ title, description: title === 'A' ? 'About A' : '' }))
const result = (type: QuestionResult['type'], values: bigint[], extra: Partial<QuestionResult> = {}): QuestionResult => ({
  type,
  options: values.map((value) => ({ value, share: null })),
  blank: false,
  consistent: true,
  ...extra,
})

describe('questionViews', () => {
  const single = meta([{ title: 'Chair', description: '', type: 'single', options: options('A', 'B'), blank: true }])

  it('labels options and the blank vote, and marks the one leader of a final result', () => {
    const [view] = questionViews(single, [result('single', [3n, 1n, 5n], { blank: true })], { final: true, counted: 9 })
    expect(view.rows.map((r) => [r.label, r.value, r.leader])).toEqual([
      ['A', 3, true],
      ['B', 1, undefined],
      ['Blank vote', 5, undefined],
    ])
    expect(view.rows[0].description).toBe('About A')
    expect(view).toMatchObject({ consistent: true, showShares: true, leaderLabel: 'Most votes', unit: { one: 'vote', many: 'votes' } })
    expect(view.total).toBeUndefined()
  })

  it('marks no leader on a tie, while voting is open, or with no votes', () => {
    const leaders = (values: bigint[], final: boolean) =>
      questionViews(single, [result('single', values, { blank: true })], { final, counted: 4 })[0].rows.filter((r) => r.leader).length
    expect(leaders([2n, 2n, 0n], true)).toBe(0)
    expect(leaders([3n, 1n, 0n], false)).toBe(0)
    expect(leaders([0n, 0n, 0n], true)).toBe(0)
  })

  it('reads a ranking as points without shares, and multiple choice as a share of the ballots', () => {
    const doc = meta([
      { title: 'Order', description: '', type: 'ranked', options: options('A', 'B', 'C') },
      { title: 'Pick', description: '', type: 'multiple', options: options('A', 'B', 'C'), min: 1, max: 2 },
    ])
    const [ranked, multiple] = questionViews(doc, [result('ranked', [5n, 3n, 1n]), result('multiple', [3n, 2n, 0n])], { final: true, counted: 3 })
    expect(ranked).toMatchObject({ showShares: false, leaderLabel: 'Most points', unit: { one: 'point', many: 'points' } })
    expect(multiple).toMatchObject({ showShares: true, total: 3 })
  })

  it('gives an inconsistent question no bars, no leader and its exact digits', () => {
    const huge = 18446744069414584320n
    const [view] = questionViews(single, [result('single', [huge, 1n, 0n], { blank: true, consistent: false })], { final: true, counted: 2 })
    expect(view.consistent).toBe(false)
    expect(view.rows).toEqual([])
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
    expect(shortName('3fa9c1d2'.padEnd(64, '0'))).toBe('Election 3fa9c1d2')
  })
})
