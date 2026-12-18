import { Link, Text } from '@chakra-ui/react'
import { Term, type TimelineStep } from '@vocdoni/wardens-ui'
import { Link as RouterLink } from 'react-router'
import type { BallotDetail, ElectionState } from '~types/api'

/** What to do about a replaced ballot: the one sentence both the hub's account and a check give. */
export const REPLACED_ADVICE = 'Nothing to do if you voted again: only the latest ballot counts.'

/** Where a voter whose ballot was replaced finds the answer they came for. */
export const REPLACED_NEXT = 'To see that your latest vote is counted, check the code you got when you voted last.'

/** The one case that needs a person, said last and without alarm. */
export const REPLACED_ORGANIZER = 'Only if you did not change your vote yourself, let the organizer know.'

/** A timeline step, plus the one state a timeline lacks: replaced by the voter's own later ballot. */
export type JourneyStep = Omit<TimelineStep, 'status'> & { status: TimelineStep['status'] | 'replaced' }

/**
 * A ballot's path as the hub reports it: sent, logged, counted. A step the ballot did not pass is
 * marked failed with the reason, except a ballot its own voter replaced; one still ahead is pending.
 */
export const journeySteps = (ballot: BallotDetail, electionId: string, pkgDigest: string, state: ElectionState): JourneyStep[] => {
  if (ballot.status === 'unknown') {
    return [
      {
        id: 'sent',
        title: 'Not found',
        status: 'failed',
        description:
          'The hub holds no ballot with this code in this election. Check that you copied the whole code, and that this is the hub your ballot was sent to.',
      },
      { id: 'logged', title: 'Stored by the wardens and logged', status: 'pending' },
      { id: 'counted', title: 'Counted', status: 'pending' },
    ]
  }
  const sent: JourneyStep = {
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
  if (ballot.status === 'queued') {
    return [
      sent,
      {
        id: 'logged',
        title: 'Waiting for the wardens to store it',
        status: 'current',
        description: `The hub keeps your ballot in its queue, at most ${ballot.position} ahead of it. It is not stored yet.`,
      },
      { id: 'counted', title: 'Counted', status: 'pending' },
    ]
  }
  if (ballot.status === 'refused') {
    return [
      sent,
      {
        id: 'logged',
        title: 'Not stored',
        status: 'failed',
        description: `The hub took your ballot out of its queue without storing it (${ballot.reason}). If voting is still open, vote again.`,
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
  const logged: JourneyStep = {
    id: 'logged',
    title: 'Stored by the wardens and logged',
    status: 'done',
    description: (
      <>
        Enough wardens signed that they stored it, and it is in the public log, in{' '}
        <Term id='batch'>batch {ballot.batchNo}</Term>.{' '}
        <Link asChild variant='plain'>
          <RouterLink to={`/elections/${electionId}/ballots/${pkgDigest}`}>See the log entry</RouterLink>
        </Link>
      </>
    ),
  }
  const counted: JourneyStep = ballot.superseded
    ? {
        id: 'counted',
        title: 'Replaced by a newer vote from the same voter',
        status: 'replaced',
        description: (
          <>
            The same voter voted again after this ballot, so this one is not counted and the newer one is.
            <Text as='span' display='block' fontSize='sm' fontWeight='medium' mt={1} color='fg' data-testid='replaced-advice'>
              {REPLACED_ADVICE}
            </Text>
            <Text as='span' display='block' fontSize='sm' mt={1} color='fg' data-testid='replaced-next'>
              {REPLACED_NEXT}
            </Text>
            <Text as='span' display='block' fontSize='sm' mt={1}>
              The code on this page cannot be used to vote: to vote again, a voter uses the same link or sign-in they
              voted with the first time.
            </Text>
            <Text as='span' display='block' fontSize='sm' mt={1} data-testid='replaced-organizer'>
              {REPLACED_ORGANIZER}
            </Text>
          </>
        ),
      }
    : ballot.excluded
      ? {
          id: 'counted',
          title: 'Not counted: excluded',
          status: 'failed',
          description:
            'A warden reported that it could not open its share of this ballot, so it was left out of the count. Tell the organizer: this is not something a voter did wrong.',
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
