import { Box, Flex, Text, VisuallyHidden } from '@chakra-ui/react'
import type { ReactNode } from 'react'
import type { IconType } from 'react-icons'
import { LuCircle, LuCircleCheck, LuCircleDot, LuCircleX } from 'react-icons/lu'
import { utc } from '../../utils/format'
import { toMs } from '../../utils/time'
import { RelativeTime } from '../shared/RelativeTime'
import { vizVar, type VizColor } from './palette'

export type StepStatus = 'done' | 'current' | 'failed' | 'pending'

export interface TimelineStep {
  id: string
  title: string
  status: StepStatus
  /** When the step happened, or is due: an RFC 3339 time, a Date or milliseconds. */
  at?: string | number | Date | null
  description?: ReactNode
}

export interface TimelineProps {
  steps: TimelineStep[]
  /** Names the list for screen readers: "Election timeline". */
  label?: string
  /** A fixed clock in milliseconds, for tests and static pages. */
  now?: number
  'data-testid'?: string
}

// The icon's shape carries the state, so colour is never the only cue.
const LOOK: Record<StepStatus, { icon: IconType; color: VizColor; word: string }> = {
  done: { icon: LuCircleCheck, color: 'good', word: 'Done' },
  current: { icon: LuCircleDot, color: 's1', word: 'In progress' },
  failed: { icon: LuCircleX, color: 'critical', word: 'Failed' },
  pending: { icon: LuCircle, color: 'neutral', word: 'Not yet' },
}

/** The steps of a process in order, each with its state and its time in relative and exact form. */
export const Timeline = ({ steps, label = 'Timeline', now, 'data-testid': testId = 'timeline' }: TimelineProps) => (
  <Box as='ol' listStyleType='none' m={0} p={0} aria-label={label} data-testid={testId}>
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
          data-testid={`${testId}-step`}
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
              {(step.status === 'current' || step.status === 'failed') && (
                <Text as='span' fontSize='xs' fontWeight='normal' color='fg.muted' aria-hidden>
                  {` · ${look.word.toLowerCase()}`}
                </Text>
              )}
            </Text>
            {!Number.isNaN(ms) && (
              <Text fontSize='xs' color='fg.muted' data-testid={`${testId}-time`}>
                <RelativeTime value={ms} now={now} />
                {` · ${utc(new Date(ms).toISOString())}`}
              </Text>
            )}
            {step.description && (
              <Text fontSize='sm' color='fg.muted' mt={1}>
                {step.description}
              </Text>
            )}
          </Box>
        </Flex>
      )
    })}
  </Box>
)
