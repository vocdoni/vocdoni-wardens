import type { ElectionMetadata, QuestionResult, QuestionType } from '@vocdoni/wardens-sdk'
import type { ResultRow, ResultUnit } from '@vocdoni/wardens-ui'

export const TOTALS_DO_NOT_ADD_UP = 'These totals do not add up: at least one ballot broke the voting rules.'
export const NOT_PROVEN = 'Ballots are not proven valid in this election: a dishonest voter could have changed these totals.'
/** The stock caveat for an organizer, before the exact sentence. */
export const BASIC_VOTE = 'Fine for informal decisions. It does not stop a voter with technical skills from cheating.'
export const DESCRIPTION_MISMATCH = 'This election’s description does not match its settings'
export const OPEN_MODE_NOTE =
  'Anyone with the link could vote here, and nothing stopped one person from voting several times. Read this result as an informal poll.'

const VOTES: ResultUnit = { one: 'vote', many: 'votes' }
const POINTS: ResultUnit = { one: 'point', many: 'points' }

/** One question's result, ready to draw: bars when the totals add up, exact digits when not. */
export interface QuestionView {
  title: string
  description: string
  type: QuestionType
  consistent: boolean
  unit: ResultUnit
  /** False for ranked questions: points are not a share of anything. */
  showShares: boolean
  /** Multiple choice: shares are of the counted ballots, not of the ticks. */
  total?: number
  leaderLabel: string
  /** For `ResultBars`; empty when the question is not consistent. */
  rows: ResultRow[]
  /** Every option with its exact value, for the table of an inconsistent question. */
  raw: { label: string; value: string }[]
}

/**
 * Reads `decodeTally`'s answer with the document's labels. A leader is marked only on a final,
 * consistent result with one highest option; the blank option never leads.
 */
export const questionViews = (
  metadata: ElectionMetadata,
  results: readonly QuestionResult[],
  options: { final: boolean; counted: number }
): QuestionView[] =>
  metadata.questions.map((q, i) => {
    const result = results[i]
    const labels = [...q.options.map((o) => o.title), ...(result?.blank ? ['Blank vote'] : [])]
    const values = result?.options.map((o) => o.value) ?? []
    const consistent = result?.consistent === true
    const ranked = q.type === 'ranked'
    const real = values.slice(0, q.options.length)
    const top = real.reduce((max, v) => (v > max ? v : max), 0n)
    const leads = (index: number) =>
      options.final && consistent && top > 0n && index < real.length && real[index] === top && real.filter((v) => v === top).length === 1
    return {
      title: q.title,
      description: q.description,
      type: q.type,
      consistent,
      unit: ranked ? POINTS : VOTES,
      showShares: !ranked,
      ...(q.type === 'multiple' ? { total: options.counted } : {}),
      leaderLabel: ranked ? 'Most points' : 'Most votes',
      // `Number` only here: a consistent value is at most ballots × options, far below 2^53.
      rows: consistent
        ? values.map((value, index) => ({
            id: String(index),
            label: labels[index] ?? `Option ${index + 1}`,
            description: q.options[index]?.description || undefined,
            value: Number(value),
            leader: leads(index) || undefined,
          }))
        : [],
      raw: values.map((value, index) => ({ label: labels[index] ?? `Option ${index + 1}`, value: value.toString() })),
    }
  })

/** A tally without a usable description: one row per ballot field, as the hub published it. */
export const fieldRows = (tally: readonly string[]): { label: string; value: string }[] =>
  tally.map((value, i) => ({ label: `Field ${i + 1}`, value }))

/** "Election 3fa9c1d2": the name of an election whose description is missing or does not match. */
export const shortName = (electionId: string) => `Election ${electionId.slice(0, 8)}`
