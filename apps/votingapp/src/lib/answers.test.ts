import type { MetadataQuestion } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { answerLabels, answerProblem, ballotProblem, fullText, optionLocked, randomAnswers, rememberedAnswers, ruleText, tapOption } from './answers'

const q = (type: MetadataQuestion['type'], extra: Partial<MetadataQuestion> = {}): MetadataQuestion => ({
  title: 'Q',
  description: '',
  type,
  options: ['A', 'B', 'C', 'D'].map((title) => ({ title, description: '' })),
  ...extra,
})

describe('single choice', () => {
  const single = q('single')
  const withBlank = q('single', { blank: true })

  it('takes exactly one option', () => {
    expect(answerProblem(single, [])).toBe('Choose one option.')
    expect(answerProblem(single, [2])).toBeNull()
    expect(answerProblem(single, [0, 1])).toBe('Choose one option.')
  })

  it('takes the blank option only when the question has one', () => {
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
  const multi = q('multiple', { min: 2, max: 3 })
  const withBlank = q('multiple', { min: 2, max: 3, blank: true })

  it('takes min to max distinct options', () => {
    expect(answerProblem(multi, [0])).toBe('Choose 1 more option.')
    expect(answerProblem(multi, [])).toBe('Choose 2 more options.')
    expect(answerProblem(multi, [0, 1])).toBeNull()
    expect(answerProblem(multi, [0, 1, 2])).toBeNull()
    expect(answerProblem(multi, [0, 1, 2, 3])).toBe('Choose at most 3 options.')
    expect(answerProblem(multi, [1, 1])).toMatch(/twice/)
  })

  it('defaults to one and all', () => {
    const open = q('multiple')
    expect(answerProblem(open, [])).toBe('Choose 1 more option.')
    expect(answerProblem(open, [0, 1, 2, 3])).toBeNull()
  })

  it('takes the blank option alone, never with another', () => {
    expect(answerProblem(withBlank, [4])).toBeNull()
    expect(answerProblem(withBlank, [0, 4])).toMatch(/blank vote cannot be combined/)
  })

  it('toggles, stops at the maximum and swaps with the blank option', () => {
    expect(tapOption(multi, [0], 1)).toEqual([0, 1])
    expect(tapOption(multi, [0, 1], 0)).toEqual([1])
    expect(tapOption(multi, [0, 1, 2], 3)).toEqual([0, 1, 2])
    expect(optionLocked(multi, [0, 1, 2], 3)).toBe(true)
    expect(optionLocked(multi, [0, 1, 2], 2)).toBe(false)
    expect(tapOption(withBlank, [0, 1], 4)).toEqual([4])
    expect(tapOption(withBlank, [4], 2)).toEqual([2])
    expect(tapOption(withBlank, [4], 4)).toEqual([])
    expect(optionLocked(withBlank, [0, 1, 2], 4)).toBe(false)
  })
})

describe('ranked', () => {
  const ranked = q('ranked')

  it('needs every option once, best first', () => {
    expect(answerProblem(ranked, [])).toBe('Rank 4 more options.')
    expect(answerProblem(ranked, [3, 0, 1])).toBe('Rank 1 more option.')
    expect(answerProblem(ranked, [3, 0, 1, 2])).toBeNull()
    expect(answerProblem(ranked, [3, 3, 1, 2])).toMatch(/twice/)
    expect(answerProblem(q('ranked', { blank: true }), [4])).toMatch(/does not exist/)
  })

  it('appends on a tap and closes the gap when one is taken back', () => {
    expect(tapOption(ranked, [2], 0)).toEqual([2, 0])
    expect(tapOption(ranked, [2, 0, 3], 0)).toEqual([2, 3])
  })
})

describe('a whole ballot', () => {
  const questions = [q('single'), q('multiple', { min: 1, max: 2 }), q('ranked')]

  it('names the first question that is not answered', () => {
    expect(ballotProblem(questions, [[0], [], []])).toBe('Question 2: Choose 1 more option.')
    expect(ballotProblem(questions, [[0], [1], [0, 1, 2, 3]])).toBeNull()
    expect(ballotProblem([q('single')], [[]])).toBe('Choose one option.')
  })

  it('makes random ballots that follow the rules', () => {
    for (let i = 0; i < 50; i++) expect(ballotProblem(questions, randomAnswers(questions))).toBeNull()
  })

  it('says the rule and the choice in words', () => {
    expect(ruleText(q('multiple', { min: 2, max: 2 }))).toBe('Choose 2 options.')
    expect(ruleText(q('multiple', { min: 1, max: 3 }))).toBe('Choose from 1 to 3 options.')
    expect(ruleText(q('single'))).toBe('Choose one option.')
    expect(answerLabels(q('single', { blank: true }), [4])).toEqual(['Blank vote'])
    expect(answerLabels(q('ranked'), [2, 0])).toEqual(['C', 'A'])
  })
})

describe('a change of vote', () => {
  const questions = [q('single'), q('ranked')]

  it('takes remembered choices only when they still fit the questions', () => {
    expect(rememberedAnswers(questions, [[1], [3, 2, 1, 0]])).toEqual([[1], [3, 2, 1, 0]])
    expect(rememberedAnswers(questions, [[1]])).toBeUndefined()
    expect(rememberedAnswers(questions, [[9], [3, 2, 1, 0]])).toBeUndefined()
    expect(rememberedAnswers(questions, [[1], [3, 2]])).toBeUndefined()
    expect(rememberedAnswers(questions, undefined)).toBeUndefined()
  })

  it('says why the other boxes are greyed once a question is full', () => {
    const upToTwo = q('multiple', { min: 1, max: 2 })
    expect(fullText(upToTwo, [0])).toBeNull()
    expect(fullText(upToTwo, [0, 3])).toBe('You chose 2, the most allowed. Untick one to choose another.')
    expect(fullText(q('multiple'), [0, 1, 2, 3])).toBeNull()
  })
})
