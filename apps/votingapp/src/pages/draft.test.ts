import { describe, expect, it } from 'vitest'
import { checkDraft, initialDraft, int, lines, MAX_FIELDS, MAX_VOTERS, type Draft } from './draft'

const draft = (over: Partial<Draft> = {}): Draft => ({ ...initialDraft, ...over })

describe('checkDraft', () => {
  it('accepts the initial draft', () => {
    expect(checkDraft(initialDraft)).toBeUndefined()
  })

  it.each<[string, Partial<Draft>, RegExp]>([
    ['no fields', { options: ' \n ' }, /fields/],
    ['too many fields', { options: Array.from({ length: MAX_FIELDS + 1 }, (_, i) => `F${i}`).join('\n') }, /fields/],
    ['a zero maximum', { maxValue: '0' }, /maximum/],
    ['a maximum above u64', { maxValue: '18446744073709551616' }, /maximum/],
    ['a negative voter count', { voters: '-1' }, /voters/],
    ['too many voters', { voters: String(MAX_VOTERS + 1) }, /voters/],
    ['a bad extra voter id', { externalIds: 'abc' }, /64 hexadecimal/],
    ['an empty census', { voters: '0', externalIds: '' }, /at least one voter/],
    ['zero minutes', { minutes: '0' }, /1 minute/],
    ['θ above ν', { nu: '2', theta: '3' }, /committee/],
    ['θ of 1', { theta: '1' }, /committee/],
    ['q above ν', { quorumQ: '4' }, /committee/],
  ])('refuses %s', (_, over, message) => {
    expect(checkDraft(draft(over))).toMatch(message)
  })

  it('accepts a census of extra voter ids only, with 0x and any case', () => {
    expect(checkDraft(draft({ voters: '0', externalIds: `0x${'AB'.repeat(32)}\n${'cd'.repeat(32)}` }))).toBeUndefined()
  })
})

describe('draft parsing', () => {
  it('keeps the non-empty trimmed lines', () => {
    expect(lines(' a \n\n b\n')).toEqual(['a', 'b'])
  })

  it('reads whole numbers only', () => {
    expect(int(' 12 ')).toBe(12)
    expect(int('1.5')).toBeNaN()
    expect(int('-1')).toBeNaN()
    expect(int('')).toBeNaN()
  })
})
