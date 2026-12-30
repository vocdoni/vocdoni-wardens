import { Box, Flex, Text, VisuallyHidden } from '@chakra-ui/react'
import { RelativeTime, toMs, utc, vizVar, type VizColor } from '@vocdoni/wardens-ui'
import type { IconType } from 'react-icons'
import { LuCircle, LuCircleCheck, LuCircleDot, LuCircleX } from 'react-icons/lu'
import type { JourneyStep } from '~verify/journey'

// "replaced" is the voter's own doing: a tick like any finished step, in grey, since it is neither a fault nor a count.
const LOOK: Record<JourneyStep['status'], { icon: IconType; color: VizColor; word: string }> = {
  done: { icon: LuCircleCheck, color: 'good', word: 'Done' },
  current: { icon: LuCircleDot, color: 's1', word: 'In progress' },
  failed: { icon: LuCircleX, color: 'critical', word: 'Problem' },
  pending: { icon: LuCircle, color: 'neutral', word: 'Not yet' },
  replaced: { icon: LuCircleCheck, color: 'neutral', word: 'Replaced' },
}

/** A ballot's steps in order. The titles say what happened, so no state word is printed beside them. */
export const VoteJourney = ({ steps, now }: { steps: JourneyStep[]; now?: number }) => (
  <Box as='ol' listStyleType='none' m={0} p={0} aria-label='Your ballot, step by step' data-testid='vote-journey'>
    {steps.map((step, i) => {
      const look = LOOK[step.status]
      const Icon = look.icon
      const ms = toMs(step.at)
      const last = i === steps.length - 1
      return (
        <Flex
          as='li'
          key={step.id}
          gap={3}
          aria-current={step.status === 'current' ? 'step' : undefined}
          data-testid='vote-journey-step'
          data-status={step.status}
        >
          <Flex direction='column' align='center' flexShrink={0}>
            <Box fontSize='20px' lineHeight={1} style={{ color: vizVar(look.color) }} aria-hidden>
              <Icon />
            </Box>
            {!last && <Box flex='1' w='1px' minH='16px' my={1} style={{ background: vizVar('axis') }} />}
          </Flex>
          <Box pb={last ? 0 : 4} minW={0}>
            <Text fontSize='sm' fontWeight={step.status === 'pending' ? 'normal' : 'bold'} lineHeight='20px'>
              {step.title}
              <VisuallyHidden>{`: ${look.word}`}</VisuallyHidden>
            </Text>
            {!Number.isNaN(ms) && (
              <Text fontSize='xs' color='fg.muted' data-testid='vote-journey-time'>
                <RelativeTime value={ms} now={now} />
                {` · ${utc(new Date(ms).toISOString())}`}
              </Text>
            )}
            {step.description && (
              <Box fontSize='sm' color='fg.muted' mt={1}>
                {step.description}
              </Box>
            )}
          </Box>
        </Flex>
      )
    })}
  </Box>
)
