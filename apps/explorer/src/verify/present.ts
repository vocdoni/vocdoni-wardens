import { BALLOT_PROOFS_NOT_CHECKED, isReceiptParamsMismatch } from '@vocdoni/wardens-sdk'
import type { VerificationReport } from '~types/api'

export type Tone = 'green' | 'orange' | 'red' | 'gray' | 'blue'

/** How a report is shown. Built here, in one place, so the wording rules are testable. */
export interface VerdictView {
  tone: Tone
  /** The badge text. */
  label: string
  /** One sentence on what the verdict means. */
  summary: string
  /** What the check does and does not cover, in plain words. */
  notes: string[]
  /** The one of `notes` that limits a pass, shown beside the verdict rather than under it. */
  caveat?: string
  /** The same limits in the protocol's terms, for a reader who audits. */
  auditorNotes: string[]
  /** Whether the report's tally may be shown as the outcome. */
  showTally: boolean
  /** The check was anchored on the hub's own warden list. */
  selfConsistency: boolean
  /** The check proved that the election failed. */
  failed: boolean
}

export const SELF_CONSISTENCY_LABEL = "Consistent with this hub's own warden list (not an independent check)"

const FAILURES: Record<string, string> = {
  failed_inconsistent: 'the wardens published partial sums that do not agree, so there is no tally',
  failed_ceremony_timeout: 'the key ceremony did not complete',
  failed_tally_timeout: 'no result was produced before the tally deadline',
}

/** A pass names what it found, never a bare "Verified": a reader takes that word for the whole election. */
export const COUNT_CORRECT_LABEL = 'The count is correct'
export const LIST_GENUINE_LABEL = 'The signed list of counted ballots is genuine'

export const NOT_COUNTED_LABEL = 'Checked: this ballot is not counted'

export const RECEIPT_MISMATCH_LABEL = "This receipt does not match the election's signed parameters"

/** A proof-checking run that found no policy to check the proofs against: the SDK makes it `incomplete`. */
export const NO_POLICY_LABEL = 'Incomplete: the ballot proofs could not be checked'
const NO_POLICY_ERROR = 'without the ballot proofs it was asked to check'

/** Whether an `incomplete` report is a proof-checking run on an election whose hub serves no policy. */
export const isNoPolicy = (report: Pick<VerificationReport, 'verdict' | 'checkKind' | 'error'>): boolean =>
  report.verdict === 'incomplete' && report.checkKind === 'fullWithProofs' && (report.error ?? '').includes(NO_POLICY_ERROR)

/** The caveat of a pass that did not check the ballot proofs; it starts with the SDK's warning. */
export const PROOFS_NOT_CHECKED_NOTE =
  `${BALLOT_PROOFS_NOT_CHECKED.charAt(0).toUpperCase()}${BALLOT_PROOFS_NOT_CHECKED.slice(1)} in this browser: ballot ` +
  'validity rests on the hub and the wardens, who check each proof when a ballot arrives. Tick “Check every ballot ' +
  'proof” to check them yourself.'

/** What checking every ballot proof adds per ballot, measured in a browser. */
export const PROOF_BYTES_PER_BALLOT = 600_000
export const PROOF_MS_PER_BALLOT = 3

/** The extra download and work of checking the proofs of `ballots` ballots. */
export const proofCost = (ballots: number) => ({ bytes: ballots * PROOF_BYTES_PER_BALLOT, ms: ballots * PROOF_MS_PER_BALLOT })

/** A rough duration in words: "under a second", "about 12 seconds", "about 3 minutes". */
export const roughly = (ms: number) => {
  if (ms < 1_000) return 'under a second'
  if (ms < 90_000) return `about ${Math.round(ms / 1_000)} seconds`
  return `about ${Math.round(ms / 60_000)} minutes`
}

export const trustSourceLabel = (source: VerificationReport['trustSource']): string =>
  source === 'user'
    ? 'your trusted-wardens list'
    : source === 'config'
      ? "the list supplied by this explorer's operator"
      : "the hub's own warden list"

const SCOPE_PLAIN =
  'A check covers what this hub published. It cannot show that the hub lists every election, or that it logged ' +
  'every ballot sent to it: each voter can check their own ballot with their verification code.'

const SCOPE_NOTE =
  'A pass covers the counted set this hub served and authenticated. It does not show that every election is ' +
  'listed here, or that every submitted ballot was admitted.'

// What a pass covers: the anchor, the kind of check and whether the ballot proofs were checked here.
const passNotes = (report: VerificationReport): Pick<VerdictView, 'notes' | 'auditorNotes' | 'caveat'> => {
  const notes: string[] = []
  let caveat: string | undefined
  const auditorNotes: string[] = []
  if (report.trustSource === 'hub') {
    notes.push(
      'The warden keys came from the hub being checked. A hub that lies about its wardens passes this check, so it ' +
        'is not evidence about the election. Add a trusted-wardens list from the organizer or the wardens to verify.'
    )
  }
  if (report.checkKind === 'light') {
    notes.push('The quick check cannot tell why a ballot is not counted. The full check can.')
    auditorNotes.push('The light check relies on fewer than r dishonest wardens.')
  } else if (!report.ballotProofsChecked) {
    caveat = PROOFS_NOT_CHECKED_NOTE
    notes.push(caveat)
    auditorNotes.push('Ballot proofs not checked by this run: the hub and every warden checked them on admission.')
  } else {
    notes.push('Every ballot’s validity proof was re-checked in this browser.')
  }
  notes.push(SCOPE_PLAIN)
  auditorNotes.push(SCOPE_NOTE)
  return { notes, auditorNotes, caveat }
}

/** Turns a report into its badge, summary and caveats. */
export const presentReport = (report: VerificationReport): VerdictView => {
  const selfConsistency = report.trustSource === 'hub'
  const failed = report.verdict === 'verified' && (report.state ?? '').startsWith('failed')
  const base = { notes: [] as string[], auditorNotes: [] as string[], showTally: false, selfConsistency, failed }

  switch (report.verdict) {
    case 'verified': {
      const reason = failed ? (FAILURES[report.state ?? ''] ?? 'it ended in a failed state') : ''
      // A check against the hub's own list is never called "verified", whatever it found.
      if (selfConsistency) {
        return {
          ...base,
          tone: 'orange',
          label: SELF_CONSISTENCY_LABEL,
          summary: failed
            ? `By the hub's own warden list, the election failed: ${reason}.`
            : "The data this hub served is consistent with the warden list the same hub serves. That is a check of the hub against itself.",
          ...passNotes(report),
          showTally: !failed && report.tally !== null,
        }
      }
      if (failed) {
        return {
          ...base,
          tone: 'blue',
          label: 'Verified: the election failed',
          summary: `The check confirms that this election failed: ${reason}.`,
          ...passNotes(report),
        }
      }
      // A proven absence passes the light check, but the ballot is not counted: never green.
      if (report.checkKind === 'light' && report.receipt?.counted === false) {
        return {
          ...base,
          tone: 'orange',
          label: NOT_COUNTED_LABEL,
          summary:
            'The quick check passed and proves that this ballot is not on the list of counted ballots the wardens ' +
            'signed. It cannot tell why; the full check can.',
          ...passNotes(report),
          showTally: report.tally !== null,
        }
      }
      return {
        ...base,
        tone: 'green',
        label: report.checkKind === 'light' ? LIST_GENUINE_LABEL : COUNT_CORRECT_LABEL,
        summary:
          report.checkKind === 'light'
            ? 'The quick check passed: the list of counted ballots the wardens signed was checked against the trusted ' +
              'wardens list and the election settings in your code.'
            : 'Your browser checked everything this hub published for this election: the public log, the wardens’ ' +
              'signatures, that each voter was allowed to vote, which ballots were left out, and the adding-up.',
        ...passNotes(report),
        showTally: report.tally !== null,
      }
    }
    case 'refuted':
      return {
        ...base,
        tone: 'red',
        label: 'Refuted',
        summary: 'The data this hub served does not pass the check. Do not rely on the result shown for this election.',
      }
    case 'notClosed':
      return {
        ...base,
        tone: 'blue',
        label: 'Not closed yet',
        summary: 'This election has no result manifest yet, so there is nothing to verify. Try again once it has finished.',
      }
    case 'cancelled':
      return { ...base, tone: 'gray', label: 'Cancelled', summary: 'The check was stopped before it finished.' }
    default:
      // Receipts are unsigned, so a mismatch says nothing against the hub: a warning, never red.
      if (isNoPolicy(report)) {
        return {
          ...base,
          tone: 'gray',
          label: NO_POLICY_LABEL,
          summary:
            'This hub serves no ballot policy for this election, so its ballot proofs cannot be checked against one. ' +
            'This says nothing about the count: run the check without “Check every ballot proof” to check it.',
        }
      }
      if (isReceiptParamsMismatch(report)) {
        return {
          ...base,
          tone: 'orange',
          label: RECEIPT_MISMATCH_LABEL,
          summary:
            'The election parameters in this receipt are not the ones the trusted wardens and the organizer signed ' +
            'for this election. The receipt may be of another election or hub, or altered. This says nothing about ' +
            'the election itself.',
        }
      }
      return {
        ...base,
        tone: 'gray',
        label: 'Incomplete',
        summary: 'The check could not finish. This says nothing about the election, good or bad; run it again.',
      }
  }
}
