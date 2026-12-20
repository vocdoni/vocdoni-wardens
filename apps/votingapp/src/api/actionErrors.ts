import {
  BallotError,
  BallotSubmissionError,
  ElectionFailedError,
  ElectionNotReadyError,
  ElectionSubmissionError,
  GateError,
  HubApiError,
  HubNetworkError,
  TrustAnchorError,
  WaitTimeoutError,
  WardensError,
  WasmError,
} from '@vocdoni/wardens-sdk'

/**
 * A signed call's failure in the reader's terms. SDK messages never carry a hub's text, so they
 * can be shown as they are; the common cases get a sentence of their own.
 */
const GATE_REASONS: Record<string, string> = {
  bad_solution: 'The robot check did not pass. Try again.',
  solution_expired: 'The robot check took too long and expired. Try again.',
  solution_used: 'The robot check was already used. Try again.',
  election_not_found: 'The invitation service does not know this vote.',
  election_not_ready: 'Voting is not open.',
  not_csp: 'This vote does not use the invitation service.',
  wrong_csp_key: 'This vote was made for another invitation service.',
  cap_reached: 'Every place in this vote is taken, so no new voter can join.',
  credential_limit: 'Too many people voted from this network in the last hour. Try again later.',
  rate_limited: 'The invitation service is receiving too many requests. Wait a minute and try again.',
  too_many_invitations: 'This vote has used all its invitations.',
  census_too_large: 'The invitation service only sends invitations for votes of up to 50 voters.',
  not_email_access: 'This vote was not created for e-mail invitations.',
  bad_address: 'One of the addresses is not a valid e-mail address.',
  duplicate_address: 'An address is in the list twice.',
  mail_disabled: 'The invitation service cannot send e-mail.',
  hub_unavailable: 'The invitation service could not reach the voting service. Try again in a moment.',
  store_unavailable: 'The invitation service is not able to work right now. Try again in a moment.',
}

/** A gate refusal in the reader's words; an unknown code is shown as the gate sent it. */
export const gateErrorText = (err: GateError): string =>
  GATE_REASONS[err.reason] ?? `The invitation service refused the request (${err.reason}).`

export const actionErrorText = (err: unknown): string => {
  if (err instanceof GateError) return gateErrorText(err)
  if (err instanceof TrustAnchorError) return 'This site has no list of trusted wardens, which this needs. Set one in the menu at the top right.'
  if (err instanceof HubNetworkError) {
    return 'The voting service did not answer. It may be down for a moment: try again. For the site’s operator: the hub did not answer, or does not allow this page to write (--cors-write-origin).'
  }
  if (err instanceof HubApiError) {
    if (err.hubCode === 'Unauthorized') return 'The voting service does not let this browser create votes: its key is not in the hub’s organizer allowlist.'
    if (err.hubCode === 'CommitteeNotConnected') return 'Not enough trusted wardens are connected to the voting service right now. Try again later, or ask for fewer under Advanced.'
    if (err.hubCode === 'NotOpen') return 'This vote is not open for voting.'
    return `The voting service refused the request (${err.hubCode}). ${err.message}`
  }
  if (err instanceof BallotError) {
    if (err.reason === 'NotInCensus') return 'This link is not on the list of voters of this vote.'
    if (err.reason === 'VoterCapReached') return 'Every place in this vote is taken, so no new voter can join.'
    if (err.reason === 'NoCredential' || err.reason === 'BadCredential') return 'Your voting pass was not accepted. Try again to get a new one.'
    return `The voting service refused the ballot (${err.reason}).`
  }
  if (err instanceof BallotSubmissionError) {
    return err.outcome === 'unknown'
      ? 'The ballot was sent but the answer was lost, so it may or may not have arrived. Vote again to be sure: only your last vote counts.'
      : `The ballot was built but not accepted. ${actionErrorText(err.cause)}`
  }
  if (err instanceof ElectionSubmissionError) {
    return err.outcome === 'unknown'
      ? 'The vote was signed but the voting service’s answer was lost. It may exist: its keys are kept under My votes, and its page shows whether the service has it.'
      : `The vote was not created. ${actionErrorText(err.cause)}`
  }
  if (err instanceof ElectionNotReadyError) return 'The vote is not ready yet: it is still being set up. Try again in a minute.'
  if (err instanceof ElectionFailedError) return `The vote failed (${err.failure}).`
  if (err instanceof WaitTimeoutError) return 'Gave up waiting. It may still get there: this page keeps checking.'
  if (err instanceof WasmError) {
    return err.reason === 'trap' || err.reason === 'worker'
      ? 'This device could not finish the work, most likely for lack of free memory. Close other tabs or apps and try again.'
      : 'The code this page needs did not load. Check your connection and try again.'
  }
  if (err instanceof WardensError) return `${err.message} (${err.code})`
  return err instanceof Error ? err.message : String(err)
}
