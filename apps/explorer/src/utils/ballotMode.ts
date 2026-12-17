import type { BallotPolicy } from '~types/api'
import { decimal } from '@vocdoni/wardens-ui'

const n = (value: bigint | number) => decimal(String(value))

/** The rules a verified ballot proves, one sentence each, from the policy's ballot mode. */
export const ballotRules = ({ mode, maxWeight }: BallotPolicy): string[] => {
  const rules: string[] = []
  if (mode.uniqueValues) rules.push('Every field holds a different value.')
  const cost = mode.costExponent === 1 ? 'The values of a ballot add up' : `The values of a ballot, each raised to the power ${mode.costExponent}, add up`
  const limit = mode.costFromWeight ? 'the voter’s weight' : n(mode.maxValueSum)
  rules.push(mode.minValueSum > 0n ? `${cost} to between ${n(mode.minValueSum)} and ${limit}.` : `${cost} to at most ${limit}.`)
  if (mode.weighted) rules.push(`Each value counts multiplied by the voter’s weight (at most ${n(maxWeight)}).`)
  else if (mode.costFromWeight) rules.push(`A voter’s weight is at most ${n(maxWeight)}.`)
  return rules
}

/** `0 to 3`: the values one field of a ballot may hold. */
export const valueRange = ({ mode }: BallotPolicy) => `${n(mode.minValue)} to ${n(mode.maxValue)}`
