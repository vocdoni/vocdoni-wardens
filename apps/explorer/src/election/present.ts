import type { BallotLayout, LayoutKind, LayoutResult, MetadataDocument, TimelineStep as ApiTimelineStep } from '@vocdoni/wardens-sdk'
import { plural, utc, type ResultRow, type StepStatus, type TimelineStep } from '@vocdoni/wardens-ui'
import type { ElectionDetail, ElectionState, VerificationReport } from '~types/api'

/** The sentences the design fixes word for word. Tests and both apps rely on them. */
export const TEXT = {
  inconsistent: 'These totals do not add up: at least one ballot broke the voting rules.',
  mismatch: "This election's description does not match its settings",
  checked: 'checked by your browser: these totals are the sum of the counted ballots',
  self: "consistent with this hub's own data, not independently checked",
  matches: 'matches the published results',
  foreignHub: 'This link names a hub this site does not use',
  organizer: 'written by the organizer; bound to this election id, checked',
  devices: "as stated by voters' devices",
} as const

export const shortId = (electionId: string) => electionId.slice(0, 8)

/** A date to the minute in UTC: enough to tell two elections of one title apart. */
export const shortDate = (value: string | number) => utc(new Date(value).toISOString()).replace(/:\d\d UTC$/, ' UTC')

/**
 * What tells an election from another of the same title: when it was created, or when its voting
 * starts where the hub keeps no creation time (every list), and the start of its id.
 */
export const electionTell = (e: { electionId: string; start: string; timeline?: { step: string; at: number }[] | null }, now = Date.now()) => {
  const created = e.timeline?.find((s) => s.step === 'created')?.at
  const when =
    created !== undefined
      ? `Created ${shortDate(created)}`
      : `Voting ${Date.parse(e.start) > now ? 'starts' : 'started'} ${shortDate(e.start)}`
  return { when, id: shortId(e.electionId), text: `${when} · id ${shortId(e.electionId)}` }
}

/** The ids of the elections that share their title with another one of the same list. */
export const sameTitleIds = (elections: { electionId: string; title?: string | null }[]): Set<string> => {
  const seen = new Map<string, string[]>()
  for (const e of elections) {
    const title = e.title?.trim().toLowerCase()
    if (title) seen.set(title, [...(seen.get(title) ?? []), e.electionId])
  }
  return new Set([...seen.values()].filter((ids) => ids.length > 1).flat())
}

/** The name an election goes by: its title when one is given, else its short id. */
export const electionName = (electionId: string, title?: string | null) => title?.trim() || `Election ${shortId(electionId)}`

/** What a verified report lets the result block say: nothing, a browser check, or the hub against itself. */
export type ResultMark = 'checked' | 'self' | null

/** Only a passed check of a finished election marks the results; a hub-anchored one is never "checked". */
export const resultMark = (report: VerificationReport | undefined): ResultMark => {
  if (!report || report.verdict !== 'verified' || report.state !== 'finished' || report.tally === null) return null
  return report.trustSource === 'hub' ? 'self' : 'checked'
}

export const sameTally = (a: string[] | null | undefined, b: string[] | null | undefined) =>
  Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((v, i) => v === b[i])

/** One statement of a `yesno` layout: how many approved it, and how many counted ballots did not. */
export interface StatementView {
  id: string
  label: string
  description?: string
  yes: string
  /** Counted ballots minus `yes`: a ballot cannot tell a rejection from a blank, so never "No". */
  notApproved: string
  /** Of the counted ballots, as a fraction; `null` without ballots. */
  share: number | null
}

/** The election's one ballot read per its layout. */
export interface LayoutView {
  kind: LayoutKind
  /** What a voter could pick, in words. */
  rule: string
  consistent: boolean
  /** Bars for a consistent `single`, `multiple` or `ranked` layout. Empty otherwise: a broken total is never drawn. Ranked ones come best first. */
  rows: ResultRow[]
  /** A consistent `yesno` layout's statements. */
  statements: StatementView[]
  /** Fields shown together (`groupSize`): a presentation hint no check reads. */
  groupSize: number | null
  /** Who has the most, or that it is a tie, in a sentence. Only for a finished, consistent choice layout with votes. */
  outcome?: string
  /** Every field with its exact total, for a tally that does not add up. */
  raw: { label: string; value: string }[]
}

export const BLANK_LABEL = 'Blank vote'
export const NOT_APPROVED_LABEL = 'Did not approve'

const UNITS = { ranked: ['point', 'points'], votes: ['vote', 'votes'] } as const

const listOf = (names: string[]) => (names.length <= 2 ? names.join(' and ') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`)

// "Most", never "winner": the explorer does not know the rule the organizer decides by.
const outcomeOf = (kind: LayoutKind, leaders: { label: string }[], top: bigint) => {
  const [one, many] = UNITS[kind === 'ranked' ? 'ranked' : 'votes']
  const amount = plural(Number(top), one, many)
  if (leaders.length === 1) return `Most ${many}: ${leaders[0].label}, with ${amount}.`
  return `Tie for the most ${many}: ${listOf(leaders.map((l) => l.label))}, with ${amount} each.`
}

/** The options of a layout, or the statements of a `yesno` one. */
export const choicesOf = (layout: BallotLayout) => (layout.type === 'yesno' ? layout.statements : layout.options)

/** What a voter could pick, in words, from the checked document's layout. */
export const layoutRule = (layout: BallotLayout): string => {
  switch (layout.type) {
    case 'single':
      return layout.blank ? 'One choice, or a blank vote' : 'One choice'
    case 'multiple':
      if (layout.min === layout.max) return `Pick ${layout.min}`
      return layout.min === 0 ? `Pick up to ${layout.max}` : `Pick ${layout.min} to ${layout.max}`
    case 'ranked':
      return 'Ranking: points per option'
    case 'yesno':
      return `Approve any of ${layout.statements.length} statements`
  }
}

/** The layout's name, for the parameters. */
export const LAYOUT_NAMES: Record<LayoutKind, string> = {
  single: 'Single choice',
  multiple: 'Multiple choice',
  ranked: 'Ranking (Borda points)',
  yesno: 'Yes/no statements',
}

/**
 * Joins the checked document's layout with its decoded totals. `finished` allows a leader: the
 * one option with the most, never the blank one and never a tie, which `outcome` names instead.
 */
export const layoutView = (doc: Pick<MetadataDocument, 'metadata' | 'layout'>, result: LayoutResult, finished: boolean): LayoutView => {
  const layout = doc.metadata.layout
  const choices = choicesOf(layout)
  const kind = layout.type
  const options = result.options.map((o, j) => ({
    label: choices[j]?.title ?? BLANK_LABEL,
    description: choices[j]?.description || undefined,
    blank: j >= choices.length,
    value: o.value,
    share: o.share,
    notApproved: o.notApproved,
  }))
  const consistent = result.consistent && result.kind === kind
  const base = {
    kind,
    rule: layoutRule(layout),
    consistent,
    groupSize: doc.layout.groupSize,
    raw: options.map((o) => ({ label: o.label, value: o.value.toString() })),
  }
  if (kind === 'yesno') {
    const statements = options.map((o, j) => ({
      id: String(j),
      label: o.label,
      description: o.description,
      yes: o.value.toString(),
      notApproved: (o.notApproved ?? 0n).toString(),
      share: o.share,
    }))
    return { ...base, rows: [], statements: consistent ? statements : [] }
  }
  const named = options.filter((o) => !o.blank)
  const top = named.reduce((max, o) => (o.value > max ? o.value : max), 0n)
  const leaders = named.filter((o) => o.value === top)
  const leader = finished && consistent && top > 0n && leaders.length === 1 ? leaders[0] : undefined
  // Number() is safe here only: a consistent total is at most the ballots counted times a small rank.
  const rows = options.map((o, j) => ({ id: String(j), label: o.label, description: o.description, value: Number(o.value), leader: o === leader }))
  // Points read as a ranking, so the list is one: best first, ties in ballot order.
  if (kind === 'ranked') rows.sort((a, b) => b.value - a.value)
  return {
    ...base,
    rows: consistent ? rows : [],
    statements: [],
    outcome: finished && consistent && top > 0n ? outcomeOf(kind, leaders, top) : undefined,
  }
}

const RANK: Record<ElectionState, number> = { key_ceremony: 0, ready: 1, closing: 2, tallying: 3, finished: 4, failed: -1 }
// A tally timeout can strike while closing or tallying; the state does not say which.
const FAILED_AFTER: Record<string, number> = { ceremony_timeout: 0, tally_timeout: 2, inconsistent: 3 }

// Each step is an event once it happened, and the phase that leads to it while it is the next one.
const STEPS: { id: ApiTimelineStep['step']; title: string; words: string; ahead?: { title: string; words: string } }[] = [
  { id: 'created', title: 'Election created', words: 'The organizer signed the settings and named the wardens.' },
  {
    id: 'ready',
    title: 'Wardens ready',
    words: 'Every warden published a fresh key for this election. Voting can open.',
    ahead: { title: 'Wardens preparing their keys', words: 'Every warden is making a fresh key for this election.' },
  },
  {
    id: 'closing',
    title: 'Voting closed',
    words: 'No more ballots are accepted.',
    ahead: { title: 'Voting open', words: 'Ballots are accepted until voting ends. A voter can vote again: the latest ballot counts.' },
  },
  {
    id: 'tallying',
    title: 'Counting started',
    words: 'The wardens agreed on which ballots count.',
    ahead: { title: 'Closing the vote', words: 'The wardens are agreeing on which ballots count.' },
  },
  {
    id: 'finished',
    title: 'Results published',
    words: 'Enough pieces came together to open the totals, and only the totals.',
    ahead: { title: 'Counting', words: 'Each warden adds up its shares and publishes its piece of the total.' },
  },
]

/**
 * The election's life as dated steps. Times are the hub's own clock, and absent on a hub that
 * keeps none: the order then comes from the state alone.
 */
export const timelineSteps = (
  election: Pick<ElectionDetail, 'state' | 'failure' | 'end' | 'timeline'>,
  failureWords?: string
): TimelineStep[] => {
  const at = (id: string) => election.timeline?.find((s) => s.step === id)?.at
  const failed = election.state === 'failed'
  const reached = failed ? (FAILED_AFTER[election.failure ?? ''] ?? 2) : RANK[election.state]
  const steps = STEPS.slice(0, failed ? reached + 1 : STEPS.length).map((step, i): TimelineStep => {
    const status: StepStatus = i <= reached ? 'done' : i === reached + 1 && !failed ? 'current' : 'pending'
    // The end of voting is signed, so a step still ahead can show when it is due.
    const due = step.id === 'closing' && status !== 'done' ? election.end : undefined
    const text = status === 'current' && step.ahead ? step.ahead : step
    return { id: step.id, title: text.title, status, at: at(step.id) ?? due, description: status === 'pending' ? undefined : text.words }
  })
  if (failed) {
    steps.push({
      id: 'failed',
      title: 'Election failed',
      status: 'failed',
      at: at('failed'),
      description: `${failureWords ?? 'It ended without a result'}. A failed election is never retried: the organizer has to create a new one.`,
    })
  }
  return steps
}

/** Ballots that replaced an earlier one of the same voter. */
export const revotes = (ballotCount: number, voterCount: number) => Math.max(0, ballotCount - voterCount)

/** Why there are more ballots than people who voted, in a sentence. */
export const ballotsHelp = (ballotCount: number, voterCount: number) => {
  const extra = revotes(ballotCount, voterCount)
  if (ballotCount === 0) return 'No ballot has arrived yet'
  if (extra === 0) return 'One per person who voted: nobody voted again'
  return `${plural(voterCount, 'person', 'people')} voted. ${extra === 1 ? '1 earlier ballot was' : `${extra} earlier ballots were`} replaced when the voter voted again: only the latest one counts`
}
