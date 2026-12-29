import type { LayoutKind, MetadataDocument } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import {
  answerLabels,
  answerProblem,
  answerSummary,
  ballotView,
  emptyText,
  fullText,
  layoutSummary,
  optionLocked,
  randomAnswer,
  rememberedAnswer,
  ruleText,
  tapOption,
  type BallotView,
} from './answers'

const b = (kind: LayoutKind, extra: Partial<BallotView> = {}): BallotView => ({
  kind,
  options: ['A', 'B', 'C', 'D'].map((title) => ({ title, description: '' })),
  blank: false,
  min: kind === 'ranked' ? 4 : kind === 'yesno' ? 0 : 1,
  max: kind === 'single' ? 1 : 4,
  ...extra,
})

describe('ballotView', () => {
  const options = [
    { title: 'A', description: '' },
    { title: 'B', description: '' },
  ]
  const doc = (layout: unknown, checked: unknown) => ({ metadata: { layout }, layout: checked }) as unknown as MetadataDocument

  it('reads options, and the statements of a yes/no list, with the bounds the SDK checked', () => {
    expect(ballotView(doc({ type: 'multiple', options, min: 0, max: 2 }, { kind: 'multiple', blank: false, min: 0, max: 2 }))).toEqual({
      kind: 'multiple',
      options,
      blank: false,
      min: 0,
      max: 2,
    })
    expect(ballotView(doc({ type: 'yesno', statements: options }, { kind: 'yesno', blank: false, min: 0, max: 2 }))).toMatchObject({ kind: 'yesno', options })
    expect(ballotView(doc({ type: 'single', options, blank: true }, { kind: 'single', blank: true, min: 1, max: 1 })).blank).toBe(true)
  })
})

describe('single choice', () => {
  const single = b('single')
  const withBlank = b('single', { blank: true })

  it('takes exactly one option', () => {
    expect(answerProblem(single, [])).toBe('Choose one option.')
    expect(answerProblem(single, [2])).toBeNull()
    expect(answerProblem(single, [0, 1])).toBe('Choose one option.')
  })

  it('takes the blank option only when the ballot has one', () => {
    expect(answerProblem(withBlank, [4])).toBeNull()
    expect(answerProblem(single, [4])).toMatch(/does not exist/)
    expect(answerProblem(withBlank, [5])).toMatch(/does not exist/)
  })

  it('replaces the choice on a tap', () => {
    expect(tapOption(single, [0], 2)).toEqual([2])
    expect(tapOption(withBlank, [1], 4)).toEqual([4])
  })
})

describe('multiple choice', () => {
  const multi = b('multiple', { min: 2, max: 3 })
  const orNone = b('multiple', { min: 0, max: 2 })

  it('takes min to max distinct options', () => {
    expect(answerProblem(multi, [0])).toBe('Choose 1 more option.')
    expect(answerProblem(multi, [])).toBe('Choose 2 more options.')
    expect(answerProblem(multi, [0, 1])).toBeNull()
    expect(answerProblem(multi, [0, 1, 2])).toBeNull()
    expect(answerProblem(multi, [0, 1, 2, 3])).toBe('Choose at most 3 options.')
    expect(answerProblem(multi, [1, 1])).toMatch(/twice/)
  })

  it('has no blank option: with a minimum of 0 the empty ballot is the way to select none', () => {
    expect(answerProblem(multi, [4])).toMatch(/does not exist/)
    expect(answerProblem(orNone, [])).toBeNull()
    expect(emptyText(orNone, [])).toMatch(/selects no option\. You can send it like this/)
    expect(emptyText(orNone, [1])).toBeNull()
    expect(emptyText(multi, [])).toBeNull()
    expect(answerProblem(orNone, [0, 1, 2])).toBe('Choose at most 2 options.')
  })

  it('toggles and stops at the maximum', () => {
    expect(tapOption(multi, [0], 1)).toEqual([0, 1])
    expect(tapOption(multi, [0, 1], 0)).toEqual([1])
    expect(tapOption(multi, [0, 1, 2], 3)).toEqual([0, 1, 2])
    expect(tapOption(multi, [3], 1)).toEqual([1, 3])
    expect(optionLocked(multi, [0, 1, 2], 3)).toBe(true)
    expect(optionLocked(multi, [0, 1, 2], 2)).toBe(false)
  })
})

describe('ranked', () => {
  const ranked = b('ranked')

  it('needs every option once, best first', () => {
    expect(answerProblem(ranked, [])).toBe('Rank 4 more options.')
    expect(answerProblem(ranked, [3, 0, 1])).toBe('Rank 1 more option.')
    expect(answerProblem(ranked, [3, 0, 1, 2])).toBeNull()
    expect(answerProblem(ranked, [3, 3, 1, 2])).toMatch(/twice/)
    expect(answerProblem(ranked, [4])).toMatch(/does not exist/)
  })

  it('appends on a tap and closes the gap when one is taken back', () => {
    expect(tapOption(ranked, [2], 0)).toEqual([2, 0])
    expect(tapOption(ranked, [2, 0, 3], 0)).toEqual([2, 3])
  })
})

describe('yes/no list', () => {
  const yesno = b('yesno')

  it('takes any statements, all of them or none', () => {
    expect(answerProblem(yesno, [])).toBeNull()
    expect(answerProblem(yesno, [0, 1, 2, 3])).toBeNull()
    expect(answerProblem(yesno, [4])).toMatch(/does not exist/)
    expect(emptyText(yesno, [])).toMatch(/approves no statement\. You can send it like this/)
  })

  it('ticks and unticks each statement on its own, never locked', () => {
    expect(tapOption(yesno, [2], 0)).toEqual([0, 2])
    expect(tapOption(yesno, [0, 2], 2)).toEqual([0])
    expect(optionLocked(yesno, [0, 1, 2], 3)).toBe(false)
  })
})

describe('a ballot in words', () => {
  it('makes random ballots that follow the rules of every layout', () => {
    const ballots = [b('single'), b('multiple', { min: 0, max: 2 }), b('multiple', { min: 2, max: 3 }), b('ranked'), b('yesno')]
    for (const ballot of ballots) for (let i = 0; i < 50; i++) expect(answerProblem(ballot, randomAnswer(ballot))).toBeNull()
  })

  it('says the rule', () => {
    expect(ruleText(b('multiple', { min: 2, max: 2 }))).toBe('Choose 2 options.')
    expect(ruleText(b('multiple', { min: 1, max: 3 }))).toBe('Choose from 1 to 3 options.')
    expect(ruleText(b('multiple', { min: 0, max: 3 }))).toBe('Choose up to 3 options, or none.')
    expect(ruleText(b('single'))).toBe('Choose one option.')
    expect(ruleText(b('yesno'))).toBe('Tick each statement you approve. You may tick none.')
  })

  it('says the choice, and what an empty ballot is', () => {
    expect(answerLabels(b('single', { blank: true }), [4])).toEqual(['Blank vote'])
    expect(answerLabels(b('ranked'), [2, 0])).toEqual(['C', 'A'])
    expect(answerSummary(b('ranked'), [2, 0, 1, 3])).toBe('1. C, 2. A, 3. B, 4. D')
    expect(answerSummary(b('yesno'), [0, 3])).toBe('A, D')
    expect(answerSummary(b('yesno'), [])).toBe('No statement approved')
    expect(answerSummary(b('multiple', { min: 0 }), [])).toBe('No option selected')
  })

  it('names the layout for the organizer', () => {
    expect(layoutSummary(b('single', { blank: true }))).toBe('Single choice, with a blank vote')
    expect(layoutSummary(b('multiple', { min: 0, max: 2 }))).toBe('Multiple choice: choose up to 2 options, or none')
    expect(layoutSummary(b('ranked'))).toBe('Ranking, scored by points')
    expect(layoutSummary(b('yesno'))).toBe('Yes/no list of 4 statements')
  })
})

describe('a change of vote', () => {
  it('takes remembered choices only when they still fit the ballot', () => {
    expect(rememberedAnswer(b('ranked'), [3, 2, 1, 0])).toEqual([3, 2, 1, 0])
    expect(rememberedAnswer(b('ranked'), [3, 2])).toBeUndefined()
    expect(rememberedAnswer(b('single'), [9])).toBeUndefined()
    expect(rememberedAnswer(b('yesno'), [])).toEqual([])
    expect(rememberedAnswer(b('single'), undefined)).toBeUndefined()
  })

  it('says why the other boxes are greyed once a ballot is full', () => {
    const upToTwo = b('multiple', { min: 1, max: 2 })
    expect(fullText(upToTwo, [0])).toBeNull()
    expect(fullText(upToTwo, [0, 3])).toBe('You chose 2, the most allowed. Untick one to choose another.')
    expect(fullText(b('multiple'), [0, 1, 2, 3])).toBeNull()
    expect(fullText(b('yesno'), [0, 1, 2, 3])).toBeNull()
  })
})
