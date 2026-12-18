import { describe, expect, it } from 'vitest'
import { committeeText } from './format'

describe('committeeText', () => {
  it('reads a committee as the explorer does', () => {
    expect(committeeText(2, 3)).toBe('2 of 3 wardens needed to open the totals')
  })
})
