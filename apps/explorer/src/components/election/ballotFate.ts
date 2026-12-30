import type { BallotDetail } from '~types/api'

export const BALLOT_STATUS: Record<BallotDetail['status'], { label: string; palette: 'green' | 'yellow' | 'red' | 'gray'; text: string }> = {
  logged: {
    label: 'Logged',
    palette: 'green',
    text: 'The package is in the election’s log, acknowledged by a quorum of wardens.',
  },
  quarantined: {
    label: 'Quarantined',
    palette: 'yellow',
    text: 'The hub holds the package but has not logged it: a warden refused to acknowledge it. It is offered again, or rejected once a warden proves it is bad.',
  },
  rejected: {
    label: 'Rejected',
    palette: 'red',
    text: 'A warden proved the package cannot be opened, so it never entered the log.',
  },
  queued: {
    label: 'Queued',
    palette: 'yellow',
    text: 'The hub accepted the package and keeps it in its queue; the wardens have not stored it yet.',
  },
  refused: {
    label: 'Refused',
    palette: 'red',
    text: 'The hub took the package out of its queue without logging it, for the reason shown.',
  },
  unknown: {
    label: 'Unknown to this hub',
    palette: 'gray',
    text: 'The hub holds no package with this digest in this election. Check the digest, and that this is the hub the ballot was sent to.',
  },
}

/** What the hub says became of a logged ballot, in a sentence. */
export const fateText = (ballot: BallotDetail): string => {
  if (ballot.status !== 'logged') return BALLOT_STATUS[ballot.status].text
  if (ballot.superseded) return 'Not counted: the same voter cast a later ballot, and only a voter’s latest ballot counts.'
  if (ballot.excluded) return 'Not counted: it was excluded, because a warden reported it could not be opened.'
  if (ballot.counted === true) return 'Counted: it is this voter’s latest ballot and it was not excluded.'
  return 'Logged. Whether it counts is known once the election has finished: a later ballot of the same voter would replace it.'
}
