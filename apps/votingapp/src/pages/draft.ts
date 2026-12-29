import type { AccessMode, BallotLayout, LayoutKind, MetadataDraft } from '@vocdoni/wardens-sdk'

export const MIN_OPTIONS = 2
export const MAX_OPTIONS = 12
export const MAX_STATEMENTS = 64
export const MAX_LINK_VOTERS = 50
export const MAX_EMAILS = 50
export const MAX_OPEN_VOTERS = 1_000_000
const MAX_DAYS = 366

export interface OptionDraft {
  title: string
  description: string
}

/** One vote is one question: its title, one layout and that layout's options or statements. */
export interface Draft {
  title: string
  description: string
  layout: LayoutKind
  /** The options, or the statements of a yes/no list: kept when the layout changes. */
  options: OptionDraft[]
  /** Multiple choice only: `min` 0 lets a voter select none. */
  min: number
  max: number
  /** Single choice only. */
  blank: boolean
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

/** The editor's part of a draft: what `BallotEditor` reads and changes. */
export type BallotDraft = Pick<Draft, 'layout' | 'options' | 'min' | 'max' | 'blank'>

export const newOption = (): OptionDraft => ({ title: '', description: '' })

const pad = (n: number) => String(n).padStart(2, '0')

/** A date as a `datetime-local` value in local time. */
export const toLocalInput = (date: Date) =>
  `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`

export const initialDraft = (now = new Date()): Draft => ({
  title: '',
  description: '',
  layout: 'single',
  options: [newOption(), newOption()],
  min: 1,
  max: 2,
  blank: false,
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

/** The most options a layout takes: 64 statements, 12 options otherwise. */
export const maxOptions = (layout: LayoutKind) => (layout === 'yesno' ? MAX_STATEMENTS : MAX_OPTIONS)

/** "option" or "statement": what a layout's lines are called. */
export const itemWord = (layout: LayoutKind) => (layout === 'yesno' ? 'statement' : 'option')

/** The limits of a multiple choice ballot, kept inside `0 ≤ min ≤ max ≤ options` with `max ≥ 1`. */
export const clampLimits = (d: Pick<BallotDraft, 'min' | 'max' | 'options'>): { min: number; max: number } => {
  const n = d.options.length
  const max = Math.min(Math.max(d.max, 1), n)
  return { min: Math.min(Math.max(d.min, 0), max), max }
}

/** The ballot with one option more. The limits stay as the organizer set them. */
export const addOption = <T extends BallotDraft>(d: T): T => ({ ...d, options: [...d.options, newOption()] })

/** The ballot without option `index`, its limits pulled back inside the options that are left. */
export const removeOption = <T extends BallotDraft>(d: T, index: number): T => {
  const options = d.options.filter((_, n) => n !== index)
  return { ...d, options, ...clampLimits({ ...d, options }) }
}

/** A new lower or upper limit; the other one follows when they would cross. */
export const setLimit = <T extends BallotDraft>(d: T, which: 'min' | 'max', value: number): T => {
  const n = d.options.length
  if (which === 'min') {
    const min = Math.min(Math.max(value, 0), n)
    return { ...d, min, max: Math.max(clampLimits(d).max, min, 1) }
  }
  const max = Math.min(Math.max(value, 1), n)
  return { ...d, max, min: Math.min(clampLimits(d).min, max) }
}

/** What is wrong with the draft in the organizer's words, or nothing. The SDK checks it again. */
export const checkDraft = (d: Draft, now = Date.now()): string | undefined => {
  if (!d.title.trim()) return 'Give the vote a title.'
  if (chars(d.title.trim()) > 120) return 'The title is at most 120 characters.'
  if (chars(d.description) > 4000) return 'The description is at most 4,000 characters.'
  const item = itemWord(d.layout)
  const most = maxOptions(d.layout)
  if (d.options.length < MIN_OPTIONS || d.options.length > most) {
    return d.layout === 'yesno' ? `A yes/no list has ${MIN_OPTIONS} to ${most} statements.` : `The question needs ${MIN_OPTIONS} to ${most} options.`
  }
  if (d.options.some((o) => !o.title.trim())) return d.layout === 'yesno' ? 'Every statement needs its text.' : 'Every option needs a name.'
  if (d.options.some((o) => chars(o.title.trim()) > 120)) return `The text of ${item === 'option' ? 'an option' : 'a statement'} is at most 120 characters.`
  if (d.options.some((o) => chars(o.description) > 1000)) return `The description of ${item === 'option' ? 'an option' : 'a statement'} is at most 1,000 characters.`
  const titles = d.options.map((o) => o.title.trim().toLowerCase())
  if (new Set(titles).size !== titles.length) return `Two ${item}s have the same text.`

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

/** The ballot the SDK takes its mode from (`modeOfLayout`): only the fields its layout has. */
export const draftLayout = (d: BallotDraft): BallotLayout => {
  const options = d.options.map((o) => ({ title: o.title.trim(), description: o.description.trim() }))
  if (d.layout === 'single') return { type: 'single', options, ...(d.blank ? { blank: true } : {}) }
  if (d.layout === 'multiple') return { type: 'multiple', options, ...clampLimits(d) }
  if (d.layout === 'ranked') return { type: 'ranked', options }
  return { type: 'yesno', statements: options }
}

/** The description the SDK binds to the election id. `gate` goes in for open access only. */
export const draftToMetadata = (d: Draft, gateUrl?: string): MetadataDraft => ({
  title: d.title.trim(),
  description: d.description.trim(),
  layout: draftLayout(d),
  access: d.access,
  ...(d.access === 'open' && gateUrl ? { gate: gateUrl } : {}),
})
