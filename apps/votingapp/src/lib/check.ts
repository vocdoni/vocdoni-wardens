import { MAX_BALLOTS_WITH_PROOFS, PROOF_BYTES_PER_BALLOT, type Report, type VerificationPlan } from '@vocdoni/wardens-sdk'

export const CHECKED = 'Checked by your browser: these totals are the sum of the counted ballots'
export const SELF_CHECKED = 'Consistent with this hub’s own data, not independently checked'
export const PROOFS_CHECKED = 'Every counted ballot carries a proof that it follows the voting rules, and this page checked each one.'
export const PROOFS_NOT_CHECKED =
  'Ballot proofs were not checked by this page. The voting service and the wardens check them before a ballot is stored; this page only added the ballots up.'

/** Whether the page's check also verifies every ballot proof: only up to the SDK's browser limit. */
export const checksProofs = (ballotCount: number): boolean => ballotCount <= MAX_BALLOTS_WITH_PROOFS

/** Above this download the check waits for a click: a phone on mobile data should not fetch it unasked. */
export const AUTO_CHECK_BYTES = 5_000_000
/** The same limit when the size is unknown. */
export const AUTO_CHECK_BALLOTS = 200

/** What checking the proofs of `ballotCount` ballots adds to the download: the served sizes leave them out. */
export const proofBytes = (ballotCount: number): number => ballotCount * PROOF_BYTES_PER_BALLOT

/** Whether the count check starts by itself, waits for a click, or cannot run in a browser at all. */
export const checkStart = (plan: Pick<VerificationPlan, 'allowed' | 'estimatedBytes' | 'ballotCount'>): 'auto' | 'ask' | 'too-large' => {
  if (!plan.allowed) return 'too-large'
  const small = plan.estimatedBytes === null ? plan.ballotCount <= AUTO_CHECK_BALLOTS : plan.estimatedBytes <= AUTO_CHECK_BYTES
  return small ? 'auto' : 'ask'
}

/** Whether the check also verifies the ballot proofs unasked: only when they fit the same budget, else on a click. */
export const proofsUnasked = (plan: Pick<VerificationPlan, 'estimatedBytes' | 'ballotCount'>): boolean =>
  checksProofs(plan.ballotCount) && (plan.estimatedBytes ?? 0) + proofBytes(plan.ballotCount) <= AUTO_CHECK_BYTES

const sameTally = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((v, i) => v === b[i])

/** What a check covered beyond the count: the ballot proofs, and what the verifier left out. */
export interface Coverage {
  proofs: boolean
  /** The report's warnings, as the verifier wrote them ("ballot proofs not checked"). */
  warnings: string[]
  /** The size of the counted set the check rebuilt: the shares and "did not approve" use it, not the service's. */
  counted: number | null
  /** The params the check authenticated: the description is read with the totals only if it is of them. */
  paramsDigest: string | null
}

/** What a finished check lets the results say. `differs` carries the totals the check itself computed. */
export type CheckOutcome =
  | ({ kind: 'checked' } & Coverage)
  /** Anchored on the hub's own wardens list: never called checked or verified. */
  | ({ kind: 'self' } & Coverage)
  | { kind: 'differs'; tally: string[]; counted: number | null; paramsDigest: string | null }
  | { kind: 'refuted'; reason: string }
  | { kind: 'incomplete'; reason: string }

/** Reads a whole-election report against the totals the page shows. Only a passed check of a finished vote marks them. */
export const checkOutcome = (report: Report, published: readonly string[]): CheckOutcome => {
  const reason = report.error ?? ''
  if (report.verdict === 'refuted') return { kind: 'refuted', reason }
  if (report.verdict !== 'verified' || report.state !== 'finished' || report.tally === null) return { kind: 'incomplete', reason }
  const { countedCount: counted, paramsDigest } = report
  if (!sameTally(report.tally, published)) return { kind: 'differs', tally: report.tally, counted, paramsDigest }
  const coverage: Coverage = { proofs: report.ballotProofsChecked, warnings: report.warnings, counted, paramsDigest }
  return { kind: report.trustSource === 'hub' ? 'self' : 'checked', ...coverage }
}

/** "about 1.2 MB": a download size for a reader, never exact. */
export const sizeText = (bytes: number | null): string => {
  if (bytes === null) return 'a large download'
  return bytes < 1_000_000 ? `about ${Math.max(1, Math.round(bytes / 1000))} kB` : `about ${(bytes / 1_000_000).toFixed(1)} MB`
}
