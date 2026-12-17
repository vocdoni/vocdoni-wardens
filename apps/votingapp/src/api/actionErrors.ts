import {
  BallotError,
  BallotSubmissionError,
  ElectionFailedError,
  ElectionNotReadyError,
  ElectionSubmissionError,
  HubApiError,
  HubNetworkError,
  TrustAnchorError,
  WaitTimeoutError,
  WardensError,
} from '@vocdoni/wardens-sdk'

/**
 * A signed call's failure in the reader's terms. SDK messages never carry a hub's text, so they
 * can be shown as they are; the common cases get a sentence of their own.
 */
export const actionErrorText = (err: unknown): string => {
  if (err instanceof TrustAnchorError) return 'A trusted-wardens list is needed for this. Set one in the hub menu.'
  if (err instanceof HubNetworkError) {
    return 'The hub did not answer. It may be down, or it may not allow this page to write (the hub needs --cors-write-origin).'
  }
  if (err instanceof HubApiError) {
    if (err.hubCode === 'Unauthorized') return 'The hub refused the organizer key: it is not in the hub’s organizer allowlist.'
    if (err.hubCode === 'CommitteeNotConnected') return 'Not enough trusted wardens are connected to the hub for this committee.'
    if (err.hubCode === 'NotOpen') return 'The election is not open for voting.'
    return `The hub refused the request (${err.hubCode}). ${err.message}`
  }
  if (err instanceof BallotError) return `The hub refused the ballot: ${err.reason}.`
  if (err instanceof BallotSubmissionError) {
    return err.outcome === 'unknown'
      ? 'The ballot was signed but its delivery is uncertain. Check it in the explorer before voting again.'
      : `The ballot was built but not accepted. ${actionErrorText(err.cause)}`
  }
  if (err instanceof ElectionSubmissionError) {
    return err.outcome === 'unknown'
      ? 'The election was signed but the hub’s answer was lost. It may exist: its keys are kept under My elections, and its page shows whether the hub has it.'
      : `The election was not created. ${actionErrorText(err.cause)}`
  }
  if (err instanceof ElectionNotReadyError) return 'The election is not ready yet: its wardens are still in the key ceremony.'
  if (err instanceof ElectionFailedError) return `The election failed (${err.failure}).`
  if (err instanceof WaitTimeoutError) return 'Gave up waiting. The hub may still get there; the page keeps polling.'
  if (err instanceof WardensError) return `${err.message} (${err.code})`
  return err instanceof Error ? err.message : String(err)
}
