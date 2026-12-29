import type { LayoutKind, MetadataDocument, MetadataOption } from '@vocdoni/wardens-sdk'

/** A ballot's answer: option or statement indices, the blank option being `options.length`; ranked best first. */
export type Answer = number[]

/** A checked description's ballot as the pages draw it: its layout, its lines and its bounds. */
export interface BallotView {
  kind: LayoutKind
  /** The options, or the statements of a yes/no list. */
  options: readonly MetadataOption[]
  /** Single choice only. */
  blank: boolean
  /** How many lines a ballot picks: multiple choice's bounds, 0 to all for a yes/no list. */
  min: number
  max: number
}

/** The ballot of a document the SDK has checked against the election's policy. */
export const ballotView = (doc: Pick<MetadataDocument, 'metadata' | 'layout'>): BallotView => {
  const { layout } = doc.metadata
  return {
    kind: doc.layout.kind,
    options: layout.type === 'yesno' ? layout.statements : layout.options,
    blank: doc.layout.blank,
    min: doc.layout.min,
    max: doc.layout.max,
  }
}

export const blankIndex = (b: BallotView) => b.options.length

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`

/** The rule of a ballot in a voter's words. */
export const ruleText = (b: BallotView): string => {
  if (b.kind === 'single') return 'Choose one option.'
  if (b.kind === 'ranked') return 'Rank every option: tap your favourite first, then the next, until each has a number.'
  if (b.kind === 'yesno') return 'Tick each statement you approve. You may tick none.'
  if (b.min === b.max) return `Choose ${plural(b.min, 'option')}.`
  if (b.min === 0) return `Choose up to ${plural(b.max, 'option')}, or none.`
  return `Choose from ${b.min} to ${b.max} options.`
}

/** Why the answer cannot be sent yet, or `null` when it follows the rule. */
export const answerProblem = (b: BallotView, answer: Answer): string | null => {
  const n = b.options.length
  if (new Set(answer).size !== answer.length) return 'An option is chosen twice.'
  if (answer.some((i) => !Number.isInteger(i) || i < 0 || i > (b.blank ? n : n - 1))) return 'This option does not exist.'
  if (b.kind === 'ranked') {
    const left = n - answer.length
    return left === 0 ? null : `Rank ${left} more ${left === 1 ? 'option' : 'options'}.`
  }
  if (b.kind === 'single') return answer.length === 1 ? null : 'Choose one option.'
  if (b.kind === 'yesno') return null
  if (answer.length < b.min) {
    const left = b.min - answer.length
    return `Choose ${left} more ${left === 1 ? 'option' : 'options'}.`
  }
  return answer.length > b.max ? `Choose at most ${plural(b.max, 'option')}.` : null
}

/** The answer after the voter taps line `index`. A tap that the rule forbids changes nothing. */
export const tapOption = (b: BallotView, answer: Answer, index: number): Answer => {
  const chosen = answer.includes(index)
  if (b.kind === 'single') return [index]
  if (b.kind === 'ranked') return chosen ? answer.filter((i) => i !== index) : [...answer, index]
  if (chosen) return answer.filter((i) => i !== index)
  if (b.kind === 'multiple' && answer.length >= b.max) return answer
  return [...answer, index].sort((x, y) => x - y)
}

/** Whether tapping `index` would do nothing: a multiple choice ballot that is full. */
export const optionLocked = (b: BallotView, answer: Answer, index: number): boolean =>
  b.kind === 'multiple' && !answer.includes(index) && answer.length >= b.max

/** Choices kept from an earlier ballot, if they still fit the ballot; they are never trusted as stored. */
export const rememberedAnswer = (b: BallotView, kept: Answer | undefined): Answer | undefined =>
  kept && answerProblem(b, kept) === null ? [...kept] : undefined

/** Why no more options can be ticked, once a multiple choice ballot is full. */
export const fullText = (b: BallotView, answer: Answer): string | null => {
  const full = b.kind === 'multiple' && b.max < b.options.length && answer.length >= b.max
  return full ? `You chose ${b.max}, the most allowed. Untick one to choose another.` : null
}

/** What sending nothing means, for the ballots that allow it; `null` when something is chosen. */
export const emptyText = (b: BallotView, answer: Answer): string | null => {
  if (answer.length > 0 || answerProblem(b, answer) !== null) return null
  return b.kind === 'yesno'
    ? 'Nothing ticked: this ballot approves no statement. You can send it like this.'
    : 'Nothing chosen: this ballot selects no option. You can send it like this.'
}

/** A random ballot within the rules, for the organizer's demo helper. */
export const randomAnswer = (b: BallotView, random: () => number = Math.random): Answer => {
  const order = b.options.map((_, i) => i)
  for (let i = order.length - 1; i > 0; i--) {
    const j = Math.floor(random() * (i + 1))
    ;[order[i], order[j]] = [order[j], order[i]]
  }
  if (b.kind === 'ranked') return order
  if (b.kind === 'single') return [order[0]]
  return order.slice(0, b.min + Math.floor(random() * (b.max - b.min + 1))).sort((x, y) => x - y)
}

/** A ballot's layout in a few words, for the organizer's page. */
export const layoutSummary = (b: BallotView): string => {
  if (b.kind === 'single') return `Single choice${b.blank ? ', with a blank vote' : ''}`
  if (b.kind === 'ranked') return 'Ranking, scored by points'
  if (b.kind === 'yesno') return `Yes/no list of ${b.options.length} statements`
  return `Multiple choice: ${ruleText(b).toLowerCase().replace(/\.$/, '')}`
}

/** The chosen lines' names, in the voter's order, for the summary of a cast ballot. */
export const answerLabels = (b: BallotView, answer: Answer): string[] =>
  answer.map((i) => (b.blank && i === blankIndex(b) ? 'Blank vote' : (b.options[i]?.title ?? `Option ${i + 1}`)))

/** A cast ballot in one line: the ranking numbered, and words for a ballot that chose nothing. */
export const answerSummary = (b: BallotView, answer: Answer): string => {
  const labels = answerLabels(b, answer)
  if (labels.length === 0) return b.kind === 'yesno' ? 'No statement approved' : 'No option selected'
  return b.kind === 'ranked' ? labels.map((label, n) => `${n + 1}. ${label}`).join(', ') : labels.join(', ')
}
