import type { LayoutKind, LayoutResult } from '@vocdoni/wardens-sdk'
import type { ResultRow, ResultUnit } from '@vocdoni/wardens-ui'
import type { BallotView } from '~lib/answers'

export const TOTALS_DO_NOT_ADD_UP = 'These totals do not add up, which a correct count never does. Do not rely on them.'
export const DESCRIPTION_MISMATCH = 'This election’s description does not match its settings'
export const OPEN_MODE_NOTE =
  'Anyone with the link could vote here, and nothing stopped one person from voting several times. Read this result as an informal poll.'

const VOTES: ResultUnit = { one: 'vote', many: 'votes' }
const POINTS: ResultUnit = { one: 'point', many: 'points' }
const APPROVED: ResultUnit = { one: 'approved', many: 'approved' }

/** How to read each layout's numbers, said once above them. */
const NOTES: Record<LayoutKind, (b: BallotView) => string | undefined> = {
  single: () => undefined,
  multiple: (b) =>
    'Voters could choose several options, so the percentages are of the ballots and may add up to more than 100%.' +
    (b.min === 0 ? ' A ballot could select none; the count cannot show how many did.' : ''),
  ranked: () =>
    'A ranking scored by points (a Borda count), not a runoff: each ballot gives its first choice the most points and its last choice none. Points are not votes.',
  yesno: () =>
    'Each statement is counted on its own. “Did not approve” is every counted ballot that left it unticked: a ballot cannot tell a “no” from a blank.',
}

/** A result ready to draw: bars when the totals add up, exact digits when not. */
export interface ResultView {
  kind: LayoutKind
  consistent: boolean
  unit: ResultUnit
  /** False for a ranking: points are not a share of anything. */
  showShares: boolean
  /** Multiple choice and yes/no: shares are of the counted ballots, not of the ticks. */
  total?: number
  leaderLabel: string
  /** What the table view calls a line. */
  rowLabel: string
  note?: string
  /** For `ResultBars`; empty when the result is not consistent. */
  rows: ResultRow[]
  /** Every line with its exact value, for the table of an inconsistent result. */
  raw: { label: string; value: string }[]
}

/**
 * Reads `decodeTally`'s answer with the document's labels. A leader is marked only on a final,
 * consistent result with one highest option; the blank option never leads, and a yes/no list
 * has no leader: its statements do not compete.
 */
export const resultView = (ballot: BallotView, result: LayoutResult, options: { final: boolean; counted: number }): ResultView => {
  const { kind } = ballot
  const n = ballot.options.length
  const labels = [...ballot.options.map((o) => o.title), ...(result.blank ? ['Blank vote'] : [])]
  const label = (index: number) => labels[index] ?? `${kind === 'yesno' ? 'Statement' : 'Option'} ${index + 1}`
  const values = result.options.map((o) => o.value)
  const { consistent } = result
  const real = values.slice(0, n)
  const top = real.reduce((max, v) => (v > max ? v : max), 0n)
  const leads = (index: number) =>
    kind !== 'yesno' && options.final && consistent && top > 0n && index < real.length && real[index] === top && real.filter((v) => v === top).length === 1
  return {
    kind,
    consistent,
    unit: kind === 'ranked' ? POINTS : kind === 'yesno' ? APPROVED : VOTES,
    showShares: kind !== 'ranked',
    ...(kind === 'multiple' || kind === 'yesno' ? { total: options.counted } : {}),
    leaderLabel: kind === 'ranked' ? 'Most points' : 'Most votes',
    rowLabel: kind === 'yesno' ? 'Statement' : 'Option',
    note: consistent ? NOTES[kind](ballot) : undefined,
    // `Number` only here: a consistent value is at most ballots × options, far below 2^53.
    rows: consistent
      ? result.options.map((o, index) => ({
          id: String(index),
          label: label(index),
          description: ballot.options[index]?.description || undefined,
          value: Number(o.value),
          ...(o.notApproved !== null ? { detail: `${o.notApproved.toString()} did not approve` } : {}),
          leader: leads(index) || undefined,
        }))
      : [],
    raw: values.map((value, index) => ({ label: label(index), value: value.toString() })),
  }
}

/** A tally without a usable description: one row per ballot field, or per published number. */
export const fieldRows = (values: readonly string[], name: 'Field' | 'Published number' | 'Checked number' = 'Field'): { label: string; value: string }[] =>
  values.map((value, i) => ({ label: `${name} ${i + 1}`, value }))

/** "Election 3fa9c1d2": the name of an election whose description is missing or does not match. */
export const shortName = (electionId: string) => `Election ${electionId.slice(0, 8)}`
