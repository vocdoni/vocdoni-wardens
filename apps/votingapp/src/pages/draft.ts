import type { AccessMode, MetadataDraft, MetadataQuestion, QuestionType } from '@vocdoni/wardens-sdk'

export const MAX_QUESTIONS = 8
export const MIN_OPTIONS = 2
export const MAX_OPTIONS = 12
export const MAX_FIELDS = 64
export const MAX_LINK_VOTERS = 50
export const MAX_EMAILS = 50
export const MAX_OPEN_VOTERS = 1_000_000
const MAX_DAYS = 366

export interface OptionDraft {
  title: string
  description: string
}

export interface QuestionDraft {
  title: string
  description: string
  type: QuestionType
  options: OptionDraft[]
  /** Multiple choice only. */
  min: number
  max: number
  /** Not for ranked questions. */
  blank: boolean
}

export interface Draft {
  title: string
  description: string
  questions: QuestionDraft[]
  /** A `datetime-local` value, in the organizer's time zone. */
  end: string
  access: AccessMode
  /** Links: how many voters to make keys for. */
  voterCount: string
  /** E-mail: one address per line, or separated by commas. */
  emails: string
  /** Open: the most people who may take part. */
  maxVoters: string
  nu: string
  theta: string
  quorumQ: string
}

export const newOption = (): OptionDraft => ({ title: '', description: '' })

export const newQuestion = (): QuestionDraft => ({
  title: '',
  description: '',
  type: 'single',
  options: [newOption(), newOption()],
  min: 1,
  max: 2,
  blank: false,
})

const pad = (n: number) => String(n).padStart(2, '0')

/** A date as a `datetime-local` value in local time. */
export const toLocalInput = (date: Date) =>
  `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`

export const initialDraft = (now = new Date()): Draft => ({
  title: '',
  description: '',
  questions: [newQuestion()],
  end: toLocalInput(new Date(now.getTime() + 24 * 3600_000)),
  access: 'links',
  voterCount: '5',
  emails: '',
  maxVoters: '100',
  nu: '3',
  theta: '2',
  quorumQ: '2',
})

/** A whole number, or NaN for anything else (signs, decimals, blanks). */
export const int = (text: string) => (/^\d+$/.test(text.trim()) ? Number(text.trim()) : NaN)

/** The addresses of a pasted list: split on new lines, commas and semicolons, lowercased. */
export const parseEmails = (text: string): string[] =>
  text
    .split(/[\n,;]+/)
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean)

// The gate's rule: one `@`, at most 254 bytes, no whitespace or control characters.
// eslint-disable-next-line no-control-regex
const EMAIL = /^[^\s@\u0000-\u001f\u007f]+@[^\s@\u0000-\u001f\u007f]+$/
export const isEmail = (text: string) => EMAIL.test(text) && new TextEncoder().encode(text).length <= 254

const chars = (text: string) => [...text].length

/** How many ballot fields the questions take: one per option, the blank option included. */
export const fieldCount = (questions: readonly QuestionDraft[]) =>
  questions.reduce((sum, q) => sum + q.options.length + (q.blank && q.type !== 'ranked' ? 1 : 0), 0)

/** The limits of a multiple choice question, kept inside `1 ≤ min ≤ max ≤ options`. */
export const clampLimits = (q: Pick<QuestionDraft, 'min' | 'max' | 'options'>): { min: number; max: number } => {
  const n = q.options.length
  const max = Math.min(Math.max(q.max, 1), n)
  return { min: Math.min(Math.max(q.min, 1), max), max }
}

/** The question with one option more. The limits stay as the organizer set them. */
export const addOption = (q: QuestionDraft): QuestionDraft => ({ ...q, options: [...q.options, newOption()] })

/** The question without option `index`, its limits pulled back inside the options that are left. */
export const removeOption = (q: QuestionDraft, index: number): QuestionDraft => {
  const options = q.options.filter((_, n) => n !== index)
  return { ...q, options, ...clampLimits({ ...q, options }) }
}

/** A new lower or upper limit; the other one follows when they would cross. */
export const setLimit = (q: QuestionDraft, which: 'min' | 'max', value: number): QuestionDraft => {
  const n = q.options.length
  const v = Math.min(Math.max(value, 1), n)
  return which === 'min' ? { ...q, min: v, max: Math.max(clampLimits(q).max, v) } : { ...q, max: v, min: Math.min(clampLimits(q).min, v) }
}

/** What is wrong with the draft in the organizer's words, or nothing. The SDK checks it again. */
export const checkDraft = (d: Draft, now = Date.now()): string | undefined => {
  if (!d.title.trim()) return 'Give the vote a title.'
  if (chars(d.title.trim()) > 120) return 'The title is at most 120 characters.'
  if (chars(d.description) > 4000) return 'The description is at most 4,000 characters.'
  if (d.questions.length < 1 || d.questions.length > MAX_QUESTIONS) return `A vote has 1 to ${MAX_QUESTIONS} questions.`
  for (const [i, q] of d.questions.entries()) {
    const name = d.questions.length > 1 ? `Question ${i + 1}` : 'The question'
    if (!q.title.trim()) return `${name} needs a title.`
    if (chars(q.title.trim()) > 200) return `${name}: the title is at most 200 characters.`
    if (chars(q.description) > 2000) return `${name}: the description is at most 2,000 characters.`
    if (q.options.length < MIN_OPTIONS || q.options.length > MAX_OPTIONS) {
      return `${name} needs ${MIN_OPTIONS} to ${MAX_OPTIONS} options.`
    }
    if (q.options.some((o) => !o.title.trim())) return `${name}: every option needs a name.`
    if (q.options.some((o) => chars(o.title.trim()) > 120)) return `${name}: an option name is at most 120 characters.`
    if (q.options.some((o) => chars(o.description) > 1000)) return `${name}: an option description is at most 1,000 characters.`
    const titles = q.options.map((o) => o.title.trim().toLowerCase())
    if (new Set(titles).size !== titles.length) return `${name}: two options have the same name.`
  }
  if (fieldCount(d.questions) > MAX_FIELDS) return `All questions together can have at most ${MAX_FIELDS} options.`

  const end = Date.parse(d.end)
  if (Number.isNaN(end)) return 'Choose when voting ends.'
  if (end <= now + 60_000) return 'Voting must end in the future.'
  if (end > now + MAX_DAYS * 86_400_000) return `Voting can last at most ${MAX_DAYS} days.`

  if (d.access === 'links') {
    const n = int(d.voterCount)
    if (!(n >= 1 && n <= MAX_LINK_VOTERS)) return `Make 1 to ${MAX_LINK_VOTERS} voter links.`
  } else if (d.access === 'email') {
    const emails = parseEmails(d.emails)
    if (emails.length < 1) return 'Add at least one e-mail address.'
    if (emails.length > MAX_EMAILS) return `At most ${MAX_EMAILS} addresses can be invited.`
    const bad = emails.find((e) => !isEmail(e))
    if (bad) return `"${bad}" is not an e-mail address.`
    if (new Set(emails).size !== emails.length) return 'An address is in the list twice.'
  } else {
    const n = int(d.maxVoters)
    if (!(n >= 1 && n <= MAX_OPEN_VOTERS)) return 'Say how many people may take part, from 1 to 1,000,000.'
  }

  const nu = int(d.nu)
  const theta = int(d.theta)
  const q = int(d.quorumQ)
  if (!(nu >= 1 && nu <= 16 && theta >= 2 && theta <= nu && q >= theta && q <= nu)) {
    return 'Advanced: “Needed to open the totals” must be at least 2 and no more than the number of wardens, and “Needed to store a ballot” between the two.'
  }
  return undefined
}

const question = (q: QuestionDraft): MetadataQuestion => ({
  title: q.title.trim(),
  description: q.description.trim(),
  type: q.type,
  options: q.options.map((o) => ({ title: o.title.trim(), description: o.description.trim() })),
  ...(q.type === 'multiple' ? clampLimits(q) : {}),
  ...(q.blank && q.type !== 'ranked' ? { blank: true } : {}),
})

/** The description the SDK binds to the election id. `gate` goes in for open access only. */
export const draftToMetadata = (d: Draft, gateUrl?: string): MetadataDraft => ({
  title: d.title.trim(),
  description: d.description.trim(),
  questions: d.questions.map(question),
  access: d.access,
  ...(d.access === 'open' && gateUrl ? { gate: gateUrl } : {}),
})
