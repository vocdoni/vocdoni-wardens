import { Box, Flex, Text } from '@chakra-ui/react'
import type { ReactNode } from 'react'
import { LuCheck } from 'react-icons/lu'
import { PHASE_LABELS, type VotePhase } from '~sdk/vote'

/** What happens while a vote is sent, step by step; the current one carries `aria-current` and `detail`. */
export const PhaseList = ({ phases, current, detail }: { phases: readonly VotePhase[]; current: VotePhase; detail?: ReactNode }) => {
  const at = phases.indexOf(current)
  return (
    <Box as='ol' listStyleType='none' m={0} p={0} data-testid='phase-list'>
      {phases.map((phase, i) => {
        const state = i < at ? 'done' : i === at ? 'now' : 'next'
        return (
          <Flex as='li' key={phase} align={state === 'now' && detail ? 'flex-start' : 'center'} gap={3} data-phase={phase} py={2.5} data-state={state} aria-current={state === 'now' ? 'step' : undefined}>
            <Box
              as='span'
              aria-hidden
              display='flex'
              alignItems='center'
              justifyContent='center'
              flexShrink={0}
              boxSize='22px'
              borderRadius='full'
              fontSize='13px'
              color='bg.panel'
              bg={state === 'done' ? 'fg' : 'transparent'}
              border='2px solid'
              borderColor={state === 'done' ? 'fg' : 'border.emphasized'}
              // The arc of the running step turns; it stays still when the reader asks for less motion.
              borderTopColor={state === 'now' ? 'primary' : undefined}
              animation={state === 'now' ? 'spin 0.9s linear infinite' : undefined}
              _motionReduce={{ animation: 'none' }}
            >
              {state === 'done' && <LuCheck strokeWidth={3} />}
            </Box>
            <Text color={state === 'now' ? 'fg' : state === 'done' ? 'fg.muted' : 'fg.subtle'} fontWeight={state === 'now' ? 'bold' : 'normal'}>
              {PHASE_LABELS[phase]}
              {state === 'now' ? '…' : ''}
              {state === 'done' && (
                <Text as='span' color='fg.subtle'>
                  {' '}
                  done
                </Text>
              )}
              {state === 'now' && detail}
            </Text>
          </Flex>
        )
      })}
    </Box>
  )
}
