import { describe, expect, it } from 'vitest'
import type { BallotPolicy } from '~types/api'
import { ballotRules, valueRange } from '~utils/ballotMode'

const policy = (mode: Partial<BallotPolicy['mode']> = {}, maxWeight = 1n): BallotPolicy => ({
  electionId: 'e1'.repeat(32),
  paramsDigest: 'a1'.repeat(32),
  sha256: 'b1'.repeat(32),
  policyDigest: 'c1'.repeat(32),
  rulesDigest: 'd1'.repeat(32),
  maxWeight,
  mode: {
    numFields: 9,
    minValue: 0n,
    maxValue: 1000n,
    uniqueValues: false,
    costExponent: 1,
    maxValueSum: 4500n,
    minValueSum: 0n,
    costFromWeight: false,
    weighted: false,
    ...mode,
  },
  packing: { bits: 20, slots: 3, lanes: 3 },
})

describe('ballot mode wording', () => {
  it('states the value range and the sum limit', () => {
    expect(valueRange(policy())).toBe('0 to 1,000')
    expect(ballotRules(policy())).toEqual(['The values of a ballot add up to at most 4,500.'])
  })

  it('states unique values, a cost exponent, both bounds and weighting', () => {
    const rules = ballotRules(policy({ uniqueValues: true, costExponent: 2, minValueSum: 3n, weighted: true }, 16n))
    expect(rules).toEqual([
      'Every field holds a different value.',
      'The values of a ballot, each raised to the power 2, add up to between 3 and 4,500.',
      'Each value counts multiplied by the voter’s weight (at most 16).',
    ])
  })

  it('takes the limit from the voter’s weight when the mode says so', () => {
    expect(ballotRules(policy({ costFromWeight: true, maxValueSum: 0n }, 8n))).toEqual([
      'The values of a ballot add up to at most the voter’s weight.',
      'A voter’s weight is at most 8.',
    ])
  })
})
