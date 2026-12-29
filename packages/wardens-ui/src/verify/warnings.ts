import { BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND_BY_FREEZE, PROOFS_COUNTED_ONLY, type Report } from '@vocdoni/wardens-sdk'

/** A verifier code said twice: in a sentence for any reader, and in the verifier's own term for an auditor. */
export interface PlainText {
  plain: string
  /** The verifier's term, as an auditor meets it in the SDK and the CLI. */
  term: string
  /** False for a warning this build does not know: `plain` then only quotes it. */
  known: boolean
}

// Each sentence names the server by the app's own word for it: "hub" or "voting service".
const WARNINGS: [code: string, plain: (service: string) => string][] = [
  [
    BALLOT_PROOFS_NOT_CHECKED,
    (service) =>
      `This check added up the ballots, but it did not check each ballot’s proof that it follows the voting rules. ` +
      `The ${service} and the wardens check those proofs when a ballot arrives.`,
  ],
  [
    PROOFS_COUNTED_ONLY,
    (service) =>
      `The proofs of the ballots that count were checked. Ballots that do not count, because the same voter replaced ` +
      `them with a later ballot or because they were excluded, were not checked again, and the ${service} may no ` +
      `longer keep their proofs. They add nothing to the totals.`,
  ],
  [
    BODIES_NOT_BOUND_BY_FREEZE,
    (service) =>
      `This election was counted before protocol 14: the wardens did not sign a fingerprint of the counted ballots’ ` +
      `contents, so the validity of those contents rests on the ${service}.`,
  ],
]

/** A report warning in plain words. The verifier may add detail after a known warning, so the start decides. */
export const warningText = (warning: string, service = 'hub'): PlainText => {
  const found = WARNINGS.find(([code]) => warning.startsWith(code))
  return found
    ? { plain: found[1](service), term: warning, known: true }
    : { plain: `The check also reported: “${warning}”.`, term: warning, known: false }
}

/**
 * How the wardens' pieces of the count were compared, in plain words; `null` when the report says
 * nothing of it. A check that proved the election failed found pieces that disagree.
 */
export const consistencyText = (report: Pick<Report, 'consistency' | 'state'>): PlainText | null => {
  if (report.state === 'failed_inconsistent') {
    return { plain: 'The pieces of the count that the wardens published do not agree, so there are no totals.', term: 'inconsistent', known: true }
  }
  if (report.consistency === 'consistent') {
    return {
      plain: 'More wardens published a piece of the count than the minimum needed, and all the pieces agree.',
      term: 'consistent',
      known: true,
    }
  }
  if (report.consistency === 'noCrossCheck') {
    return {
      plain:
        'Exactly the minimum number of wardens published a piece of the count, so there was no spare piece to compare ' +
        'the others with. Each piece was still checked against the sums the wardens signed before counting.',
      term: 'no cross-check',
      known: true,
    }
  }
  return null
}
