import type { MetadataQuestion } from '@vocdoni/wardens-sdk'

/** One question's answer: option indices, the blank option being `options.length`; ranked best first. */
export type Answer = number[]

export const blankIndex = (q: MetadataQuestion) => q.options.length

/** How many options a voter picks in a multiple choice question: default 1 and all. */
export const limits = (q: MetadataQuestion) => ({ min: q.min ?? 1, max: q.max ?? q.options.length })

/** The rule of a question in a voter's words. */
export const ruleText = (q: MetadataQuestion): string => {
  if (q.type === 'single') return 'Choose one option.'
  if (q.type === 'ranked') return 'Rank every option: tap your favourite first, then the next, until each has a number.'
  const { min, max } = limits(q)
  if (min === max) return `Choose ${min} ${min === 1 ? 'option' : 'options'}.`
  return `Choose from ${min} to ${max} options.`
}

/** Why the answer cannot be sent yet, or `null` when it follows the rule. */
export const answerProblem = (q: MetadataQuestion, answer: Answer): string | null => {
  const n = q.options.length
  const blank = q.blank === true && q.type !== 'ranked'
  if (new Set(answer).size !== answer.length) return 'An option is chosen twice.'
  if (answer.some((i) => !Number.isInteger(i) || i < 0 || i > (blank ? n : n - 1))) return 'This option does not exist.'
  if (q.type === 'ranked') {
    const left = n - answer.length
    return left === 0 ? null : `Rank ${left} more ${left === 1 ? 'option' : 'options'}.`
  }
  if (answer.includes(n)) return answer.length === 1 ? null : 'A blank vote cannot be combined with an option.'
  if (q.type === 'single') return answer.length === 1 ? null : 'Choose one option.'
  const { min, max } = limits(q)
  if (answer.length < min) {
    const left = min - answer.length
    return `Choose ${left} more ${left === 1 ? 'option' : 'options'}.`
  }
  return answer.length > max ? `Choose at most ${max} options.` : null
}

/** The answer after the voter taps option `index`. A tap that the rule forbids changes nothing. */
export const tapOption = (q: MetadataQuestion, answer: Answer, index: number): Answer => {
  const chosen = answer.includes(index)
  if (q.type === 'single') return [index]
  if (q.type === 'ranked') return chosen ? answer.filter((i) => i !== index) : [...answer, index]
  if (index === blankIndex(q)) return chosen ? [] : [index]
  const rest = answer.filter((i) => i !== blankIndex(q))
  if (chosen) return rest.filter((i) => i !== index)
  return rest.length >= limits(q).max ? answer : [...rest, index]
}

/** Whether tapping `index` would do nothing: a multiple choice question that is full. */
export const optionLocked = (q: MetadataQuestion, answer: Answer, index: number): boolean =>
  q.type === 'multiple' &&
  index !== blankIndex(q) &&
  !answer.includes(index) &&
  answer.filter((i) => i !== blankIndex(q)).length >= limits(q).max

export const emptyAnswers = (questions: readonly MetadataQuestion[]): Answer[] => questions.map(() => [])

/** Choices kept from an earlier ballot, if they still fit the questions; they are never trusted as stored. */
export const rememberedAnswers = (questions: readonly MetadataQuestion[], kept: readonly Answer[] | undefined): Answer[] | undefined =>
  kept && kept.length === questions.length && questions.every((q, i) => answerProblem(q, kept[i]) === null)
    ? kept.map((answer) => [...answer])
    : undefined

/** Why no more options can be ticked, once a multiple choice question is full. */
export const fullText = (q: MetadataQuestion, answer: Answer): string | null => {
  const { max } = limits(q)
  const full = q.type === 'multiple' && max < q.options.length && answer.filter((i) => i !== blankIndex(q)).length >= max
  return full ? `You chose ${max}, the most allowed. Untick one to choose another.` : null
}

/** The first problem of a whole ballot, or `null` when it can be sent. */
export const ballotProblem = (questions: readonly MetadataQuestion[], answers: readonly Answer[]): string | null => {
  for (const [i, q] of questions.entries()) {
    const problem = answerProblem(q, answers[i] ?? [])
    if (problem) return questions.length > 1 ? `Question ${i + 1}: ${problem}` : problem
  }
  return null
}

/** A random ballot within the rules, for the organizer's demo helper. */
export const randomAnswers = (questions: readonly MetadataQuestion[], random: () => number = Math.random): Answer[] =>
  questions.map((q) => {
    const order = q.options.map((_, i) => i)
    for (let i = order.length - 1; i > 0; i--) {
      const j = Math.floor(random() * (i + 1))
      ;[order[i], order[j]] = [order[j], order[i]]
    }
    if (q.type === 'ranked') return order
    if (q.type === 'single') return [order[0]]
    const { min, max } = limits(q)
    return order.slice(0, min + Math.floor(random() * (max - min + 1))).sort((a, b) => a - b)
  })

/** The chosen options' names, in the voter's order, for the summary of a cast ballot. */
export const answerLabels = (q: MetadataQuestion, answer: Answer): string[] =>
  answer.map((i) => (i === blankIndex(q) ? 'Blank vote' : (q.options[i]?.title ?? `Option ${i + 1}`)))
