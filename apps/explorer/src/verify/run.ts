import type { TrustSource, VerificationProgress, VerificationReport } from '~types/api'

/**
 * What a verdict is about. A badge is shown only while the page still asks about exactly this:
 * another hub, election, trust anchor, proof option or receipt is another question.
 */
export interface RunKey {
  hubUrl: string
  electionId: string
  trustSource: TrustSource
  trustListSha256: string | null
  checkBallotProofs: boolean
  kind: 'full' | 'light'
  receipt: string | null
}

export const sameRun = (a: RunKey, b: RunKey): boolean =>
  a.hubUrl === b.hubUrl &&
  a.electionId === b.electionId &&
  a.trustSource === b.trustSource &&
  a.trustListSha256 === b.trustListSha256 &&
  a.checkBallotProofs === b.checkBallotProofs &&
  a.kind === b.kind &&
  a.receipt === b.receipt

export type RunState =
  | { status: 'idle' }
  | { status: 'running'; key: RunKey; progress: VerificationProgress | null }
  | { status: 'done'; key: RunKey; report: VerificationReport }
  | { status: 'error'; key: RunKey; message: string }

export const IDLE: RunState = { status: 'idle' }

/**
 * The run state to show given the keys the page could ask about now. A run about anything else
 * is hidden, so its badge and tally cannot be read as an answer to the current question.
 */
export const visibleRun = (state: RunState, current: RunKey[]): RunState =>
  state.status !== 'idle' && current.some((key) => sameRun(state.key, key)) ? state : IDLE
