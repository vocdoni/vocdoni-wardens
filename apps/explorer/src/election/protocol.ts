import { PROOF_BYTES_PER_BALLOT, type ProtocolVersions, type VerificationPlan } from '@vocdoni/wardens-sdk'
import { bytes } from '@vocdoni/wardens-ui'

/** One line of the technical view: a value, and what it is in a sentence. */
export interface ProtocolRow {
  id: 'hub-protocol' | 'proof-suite' | 'ballot-size' | 'proof-size' | 'proofs-root'
  label: string
  value: string
  note: string
  /** A digest the hub reports, shown in place of `value` with the hub-reported mark. */
  hash?: string
}

const hex = (suite: readonly number[]) => suite.map((b) => b.toString(16).padStart(2, '0')).join('')

/** `proofSuite` of the hub's election: `null` without a stored policy, `undefined` from an older hub. */
type Suite = { suite: string; legacy: boolean } | null | undefined

const suiteRow = (suite: Suite, current: string): ProtocolRow => ({
  id: 'proof-suite',
  label: 'Proof suite of this election',
  ...(suite === undefined
    ? { value: '—', note: `This hub does not report it. New elections use suite ${current}.` }
    : suite === null
      ? { value: '—', note: 'The hub holds no ballot policy for this election, so it cannot name the suite.' }
      : suite.legacy
        ? {
            value: `${suite.suite} (earlier suite)`,
            note: `This election was made under an earlier version of the ballot proofs. They are still verified; new elections use suite ${current}.`,
          }
        : { value: `${suite.suite} (current)`, note: 'The version of the ballot proofs this election uses: the one new elections get.' }),
})

interface Inputs {
  /** The hub's `/info` protocol version; `undefined` until it answers. */
  hubProtocol: number | undefined
  /** What this explorer's verifier speaks (`WardensSDK.protocol`). */
  sdk: Pick<ProtocolVersions, 'protocol' | 'proofSuite'>
  suite: Suite
  /** The plan of a check without proofs: its estimate is the sealed ballots alone. */
  plan: Pick<VerificationPlan, 'estimatedBytes' | 'ballotCount'> | undefined
}

/** The protocol version, the proof suite and the proof sizes of an election, as the hub and the SDK give them. */
export const protocolRows = ({ hubProtocol, sdk, suite, plan }: Inputs): ProtocolRow[] => {
  const mean = plan && plan.estimatedBytes !== null && plan.ballotCount > 0 ? Math.round(plan.estimatedBytes / plan.ballotCount) : null
  return [
    {
      id: 'hub-protocol',
      label: 'Hub protocol version',
      value: hubProtocol === undefined ? '—' : String(hubProtocol),
      note:
        hubProtocol === undefined
          ? `This explorer’s verifier speaks protocol ${sdk.protocol}.`
          : hubProtocol === sdk.protocol
            ? 'The same version this explorer’s verifier speaks.'
            : `This explorer’s verifier speaks protocol ${sdk.protocol}, so a check here may not run against this hub.`,
    },
    suiteRow(suite, hex(sdk.proofSuite)),
    {
      id: 'ballot-size',
      label: 'Sealed ballot size',
      value: mean === null ? '—' : `about ${bytes(mean)} each`,
      note: mean === null ? 'Not known: the first batch has no ballots to measure yet.' : 'The mean of the first batch, without the proof.',
    },
    {
      id: 'proof-size',
      label: 'Ballot proof size',
      value: `about ${bytes(PROOF_BYTES_PER_BALLOT)} each`,
      note: 'The verifier’s own estimate. Proofs are downloaded only by a check that verifies them.',
    },
  ]
}

const LABEL = 'Proofs root of the freeze'
const WHAT = 'A fingerprint of the counted ballots’ contents, which the wardens sign in the freeze.'

/**
 * The freeze's proofs root as the hub reports it (`null`: a freeze from before protocol 14;
 * `undefined`: an older hub), against what a check in this browser found. A check tells
 * whether the signed freeze carries a root, never its value.
 */
export const proofsRootRow = (root: string | null | undefined, bound: boolean | null | undefined): ProtocolRow => {
  const row = { id: 'proofs-root' as const, label: LABEL }
  if (typeof root === 'string') {
    const note =
      bound === true
        ? `${WHAT} The check in this browser confirmed that the signed freeze carries a root; it does not compare this value.`
        : bound === false
          ? 'The hub reports a root, but the check in this browser found a freeze without one. Do not rely on this value.'
          : `${WHAT} Shown as the hub reports it: a check on the Results tab confirms that the signed freeze carries one.`
    return { ...row, value: root, hash: root, note }
  }
  if (root === null) {
    const note =
      bound === true
        ? 'The hub reports no root, but the check in this browser found a freeze that carries one. Do not rely on what this hub reports.'
        : `This freeze is from before protocol 14: it does not bind the counted ballots’ contents.${bound === false ? ' The check in this browser found the same.' : ''}`
    return { ...row, value: 'None', note }
  }
  return {
    ...row,
    ...(bound === true
      ? { value: 'Present', note: 'Found by the check in this browser: the signed freeze carries a proofs root. This hub does not report its value.' }
      : bound === false
        ? { value: 'None', note: 'Found by the check in this browser: this freeze is from before protocol 14 and carries no proofs root.' }
        : { value: 'Not reported', note: 'This hub does not report it. A check on the Results tab finds whether the signed freeze carries one.' }),
  }
}
