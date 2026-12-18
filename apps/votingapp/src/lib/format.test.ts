import { describe, expect, it } from 'vitest'
import { committeeText, notVotedText } from './format'

describe('committeeText', () => {
  it('reads a committee as the explorer does', () => {
    expect(committeeText(2, 3)).toBe('2 of 3 wardens needed to open the totals')
  })
})

describe('notVotedText', () => {
  it('says how many on the list have not voted, and nothing when all have', () => {
    expect(notVotedText(2, 3)).toBe('1 of 3 people on the list has not voted yet. Close anyway?')
    expect(notVotedText(0, 3)).toBe('3 of 3 people on the list have not voted yet. Close anyway?')
    expect(notVotedText(3, 3)).toBeUndefined()
  })
})
