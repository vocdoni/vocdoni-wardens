import { Text } from '@chakra-ui/react'
import { failureLabel, PageSection, Timeline } from '@vocdoni/wardens-ui'
import { timelineSteps } from '~election/present'
import type { ElectionDetail } from '~types/api'

const capital = (text?: string) => (text ? text.charAt(0).toUpperCase() + text.slice(1) : undefined)

/** Where the election is in its life, with the hub's time for each step when it keeps them. */
export const ElectionTimeline = ({ election }: { election: ElectionDetail }) => (
  <PageSection title='Timeline'>
    <Timeline steps={timelineSteps(election, capital(failureLabel(election.failure)))} label='Election timeline' data-testid='election-timeline' />
    <Text fontSize='xs' color='fg.muted' mt={4} data-testid='timeline-note'>
      {election.timeline
        ? 'Step times come from the hub’s own clock and are not signed. The end of voting is signed by the organizer.'
        : 'Step times: not available on this hub. The order comes from the election’s current state.'}
    </Text>
  </PageSection>
)
