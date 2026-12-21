import { PROOF_BYTES_PER_BALLOT, type ProtocolVersions, type VerificationPlan } from '@vocdoni/wardens-sdk'
import { bytes } from '@vocdoni/wardens-ui'

/** One line of the technical view: a value, and what it is in a sentence. */
export interface ProtocolRow {
  id: 'hub-protocol' | 'proof-suite' | 'ballot-size' | 'proof-size' | 'bodies-bound'
  label: string
  value: string
  note: string
}

const hex = (suite: readonly number[]) => suite.map((b) => b.toString(16).padStart(2, '0')).join('')

interface Inputs {
  /** The hub's `/info` protocol version; `undefined` until it answers. */
  hubProtocol: number | undefined
  /** What this explorer's verifier speaks (`WardensSDK.protocol`). */
  sdk: Pick<ProtocolVersions, 'protocol' | 'proofSuite'>
  /** The plan of a check without proofs: its estimate is the sealed ballots alone. */
  plan: Pick<VerificationPlan, 'estimatedBytes' | 'ballotCount'> | undefined
}

/** The protocol version and the proof sizes of an election, from what the hub and the SDK expose. */
export const protocolRows = ({ hubProtocol, sdk, plan }: Inputs): ProtocolRow[] => {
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
    {
      id: 'proof-suite',
      label: 'Proof suite of this explorer’s verifier',
      value: hex(sdk.proofSuite),
      note:
        'The current suite. An election made under an earlier suite is still verified; the hub’s JSON API does not say ' +
        'which suite an election uses.',
    },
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

/**
 * Whether the freeze binds the counted ballots' contents (its proofs root, protocol 14), as a
 * check in this browser found it. The hub's JSON API does not serve the root, so without a
 * check the row says so.
 */
export const bodiesBoundRow = (bound: boolean | null | undefined): ProtocolRow => ({
  id: 'bodies-bound',
  label: 'Ballot contents bound by the freeze (proofs root)',
  ...(bound === true
    ? { value: 'Yes', note: 'Found by the check in this browser: the freeze the wardens signed carries the proofs root.' }
    : bound === false
      ? { value: 'No', note: 'Found by the check in this browser: this freeze is from before protocol 14 and carries no proofs root.' }
      : {
          value: 'Not checked yet',
          note: 'A check on the Results tab reads it from the freeze certificate. The hub’s JSON API does not serve the root itself.',
        }),
})
