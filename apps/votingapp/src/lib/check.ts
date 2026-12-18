import type { Report, VerificationPlan } from '@vocdoni/wardens-sdk'

export const CHECKED = 'Checked by your browser: these totals are the sum of the counted ballots'
export const SELF_CHECKED = 'Consistent with this hub’s own data, not independently checked'

/** Above this download the check waits for a click: a phone on mobile data should not fetch it unasked. */
export const AUTO_CHECK_BYTES = 5_000_000
/** The same limit when the size is unknown. */
export const AUTO_CHECK_BALLOTS = 200

/** Whether the check starts by itself, waits for a click, or cannot run in a browser at all. */
export const checkStart = (plan: Pick<VerificationPlan, 'allowed' | 'estimatedBytes' | 'ballotCount'>): 'auto' | 'ask' | 'too-large' => {
  if (!plan.allowed) return 'too-large'
  const small = plan.estimatedBytes === null ? plan.ballotCount <= AUTO_CHECK_BALLOTS : plan.estimatedBytes <= AUTO_CHECK_BYTES
  return small ? 'auto' : 'ask'
}

const sameTally = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((v, i) => v === b[i])

/** What a finished check lets the results say. `differs` carries the totals the check itself computed. */
export type CheckOutcome =
  | { kind: 'checked' }
  /** Anchored on the hub's own wardens list: never called checked or verified. */
  | { kind: 'self' }
  | { kind: 'differs'; tally: string[] }
  | { kind: 'refuted'; reason: string }
  | { kind: 'incomplete'; reason: string }

/** Reads a whole-election report against the totals the page shows. Only a passed check of a finished vote marks them. */
export const checkOutcome = (report: Report, published: readonly string[]): CheckOutcome => {
  const reason = report.error ?? ''
  if (report.verdict === 'refuted') return { kind: 'refuted', reason }
  if (report.verdict !== 'verified' || report.state !== 'finished' || report.tally === null) return { kind: 'incomplete', reason }
  if (!sameTally(report.tally, published)) return { kind: 'differs', tally: report.tally }
  return report.trustSource === 'hub' ? { kind: 'self' } : { kind: 'checked' }
}

/** "about 1.2 MB": a download size for a reader, never exact. */
export const sizeText = (bytes: number | null): string => {
  if (bytes === null) return 'a large download'
  return bytes < 1_000_000 ? `about ${Math.max(1, Math.round(bytes / 1000))} kB` : `about ${(bytes / 1_000_000).toFixed(1)} MB`
}
