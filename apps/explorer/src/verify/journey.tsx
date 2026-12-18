import { Link } from '@chakra-ui/react'
import type { TimelineStep } from '@vocdoni/wardens-ui'
import { Link as RouterLink } from 'react-router'
import type { BallotDetail, ElectionState } from '~types/api'

/**
 * A ballot's path as the hub reports it: sent, logged in a batch, counted. A step the ballot did
 * not pass is marked failed with the reason; one still ahead is pending.
 */
export const journeySteps = (ballot: BallotDetail, electionId: string, pkgDigest: string, state: ElectionState): TimelineStep[] => {
  if (ballot.status === 'unknown') {
    return [
      {
        id: 'sent',
        title: 'Not found',
        status: 'failed',
        description:
          'The hub holds no ballot with this code in this election. Check that you copied the whole code, and that this is the hub your ballot was sent to.',
      },
      { id: 'logged', title: 'Logged in a batch', status: 'pending' },
      { id: 'counted', title: 'Counted', status: 'pending' },
    ]
  }
  const sent: TimelineStep = {
    id: 'sent',
    title: 'Sent',
    status: 'done',
    at: ballot.status === 'logged' ? ballot.castAt : undefined,
    description: 'The hub received your sealed ballot. It cannot read it. The time is the one your device signed.',
  }
  if (ballot.status === 'quarantined') {
    return [
      sent,
      {
        id: 'logged',
        title: 'Held back, not logged yet',
        status: 'current',
        description: 'A warden refused to sign for this ballot. The hub offers it to the wardens again, or rejects it once a warden proves it is bad.',
      },
      { id: 'counted', title: 'Counted', status: 'pending' },
    ]
  }
  if (ballot.status === 'rejected') {
    return [
      sent,
      {
        id: 'logged',
        title: 'Rejected',
        status: 'failed',
        description: 'A warden proved that this ballot cannot be opened, so it never entered the log. If voting is still open, vote again.',
      },
      { id: 'counted', title: 'Counted', status: 'pending' },
    ]
  }
  const logged: TimelineStep = {
    id: 'logged',
    title: `Logged in batch ${ballot.batchNo}`,
    status: 'done',
    description: (
      <>
        Enough wardens signed that they stored it, and it is in the public log.{' '}
        <Link asChild variant='plain'>
          <RouterLink to={`/elections/${electionId}/ballots/${pkgDigest}`}>See the log entry</RouterLink>
        </Link>
      </>
    ),
  }
  const counted: TimelineStep = ballot.superseded
    ? {
        id: 'counted',
        title: 'Not counted: replaced by a later vote',
        status: 'failed',
        description: 'The same voter sent a newer ballot. Only the latest one counts, so this one does not.',
      }
    : ballot.excluded
      ? {
          id: 'counted',
          title: 'Not counted: excluded',
          status: 'failed',
          description: 'A warden reported that it could not open its share of this ballot, so it was left out of the count.',
        }
      : ballot.counted
        ? { id: 'counted', title: 'Counted', status: 'done', description: 'Your ballot is one of the ballots the results were added up from.' }
        : {
            id: 'counted',
            title: 'Counted',
            status: state === 'failed' ? 'pending' : 'current',
            description:
              state === 'failed'
                ? 'This election failed, so nothing was counted.'
                : 'Not yet: the count happens when voting closes. If you vote again before then, your newer ballot replaces this one.',
          }
  return [sent, logged, counted]
}
