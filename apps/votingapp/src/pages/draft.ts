import { isId } from '@vocdoni/wardens-sdk'

export const MAX_FIELDS = 32
export const MAX_VOTERS = 50
const MAX_U64 = 18446744073709551615n

export interface Draft {
  title: string
  options: string
  maxValue: string
  voters: string
  externalIds: string
  minutes: string
  nu: string
  theta: string
  quorumQ: string
}

export const initialDraft: Draft = {
  title: 'Test election',
  options: 'Option A\nOption B\nOption C',
  maxValue: '1',
  voters: '5',
  externalIds: '',
  minutes: '60',
  nu: '3',
  theta: '2',
  quorumQ: '2',
}

/** The non-empty lines of a textarea, trimmed. */
export const lines = (text: string) => text.split('\n').map((l) => l.trim()).filter(Boolean)

/** A whole number, or NaN for anything else (signs, decimals, blanks). */
export const int = (text: string) => (/^\d+$/.test(text.trim()) ? Number(text.trim()) : NaN)

/** What is wrong with the draft, or nothing. */
export const checkDraft = (d: Draft): string | undefined => {
  const options = lines(d.options)
  if (options.length < 1 || options.length > MAX_FIELDS) return `Give 1 to ${MAX_FIELDS} fields, one per line.`
  if (!/^\d+$/.test(d.maxValue.trim()) || BigInt(d.maxValue) < 1n || BigInt(d.maxValue) > MAX_U64) {
    return 'The maximum value is a whole number from 1 up.'
  }
  const voters = int(d.voters)
  if (!(voters >= 0 && voters <= MAX_VOTERS)) return `Make 0 to ${MAX_VOTERS} voters.`
  const bad = lines(d.externalIds).find((id) => !isId(id))
  if (bad) return 'An extra voter id is 64 hexadecimal characters.'
  if (voters + lines(d.externalIds).length < 1) return 'The census needs at least one voter.'
  const minutes = int(d.minutes)
  if (!(minutes >= 1 && minutes <= 366 * 24 * 60)) return 'Voting lasts from 1 minute to 366 days.'
  const nu = int(d.nu)
  const theta = int(d.theta)
  const q = int(d.quorumQ)
  if (!(nu >= 1 && theta >= 2 && theta <= nu && q >= 1 && q <= nu)) {
    return 'The committee needs ν ≥ θ ≥ 2 and 1 ≤ q ≤ ν.'
  }
  return undefined
}

