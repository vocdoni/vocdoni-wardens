import { Box, Flex, Text } from '@chakra-ui/react'
import { LuCheck, LuX } from 'react-icons/lu'
import { failureLabel } from '~components/shared/Tags'
import type { ElectionState } from '~types/api'

const STEPS: { state: ElectionState; label: string; hint: string }[] = [
  { state: 'key_ceremony', label: 'Key ceremony', hint: 'Every warden publishes its election keys' },
  { state: 'ready', label: 'Voting', hint: 'Ballots are logged in batches' },
  { state: 'closing', label: 'Closing', hint: 'Wardens report exclusions; the counted set is frozen' },
  { state: 'tallying', label: 'Tallying', hint: 'Wardens publish partial sums' },
  { state: 'finished', label: 'Finished', hint: 'The tally is published' },
]

// Where a failure happened. A tally timeout can strike while closing or tallying; the state alone
// does not say which, so it is shown at the later step.
const FAILED_AT: Record<string, number> = { ceremony_timeout: 0, tally_timeout: 3, inconsistent: 3 }

type Status = 'done' | 'current' | 'pending' | 'failed'

/** Positions an election on its lifecycle, as an index with a status per step. */
export const lifecycleOf = (state: ElectionState, failure?: string | null): Status[] => {
  const failedAt = state === 'failed' ? (FAILED_AT[failure ?? ''] ?? 3) : -1
  const at = state === 'failed' ? failedAt : STEPS.findIndex((s) => s.state === state)
  return STEPS.map((_, i) => {
    if (failedAt >= 0) return i < failedAt ? 'done' : i === failedAt ? 'failed' : 'pending'
    if (state === 'finished') return 'done'
    return i < at ? 'done' : i === at ? 'current' : 'pending'
  })
}

const dot = (status: Status) => {
  if (status === 'done') return { bg: 'primary', color: 'bg.panel', border: 'primary' }
  if (status === 'failed') return { bg: 'red.solid', color: 'white', border: 'red.solid' }
  if (status === 'current') return { bg: 'bg.panel', color: 'primary', border: 'primary' }
  return { bg: 'bg.panel', color: 'fg.subtle', border: 'border.emphasized' }
}

/**
 * The election's lifecycle, drawn from its state alone: the hub serves no time for any step, so
 * none is shown.
 */
export const Lifecycle = ({ state, failure }: { state: ElectionState; failure?: string | null }) => {
  const statuses = lifecycleOf(state, failure)
  return (
    <Box>
      <Flex as='ol' direction={{ base: 'column', md: 'row' }} gap={{ base: 3, md: 0 }} listStyleType='none' m={0} p={0}>
        {STEPS.map((step, i) => {
          const status = statuses[i]
          const style = dot(status)
          return (
            <Flex
              as='li'
              key={step.state}
              flex='1'
              direction={{ base: 'row', md: 'column' }}
              gap={{ base: 3, md: 2 }}
              align={{ base: 'center', md: 'flex-start' }}
              aria-current={status === 'current' ? 'step' : undefined}
              data-status={status}
              minW={0}
            >
              <Flex align='center' w={{ md: 'full' }} flexShrink={0}>
                <Flex
                  boxSize='26px'
                  borderRadius='full'
                  align='center'
                  justify='center'
                  border='2px solid'
                  borderColor={style.border}
                  bg={style.bg}
                  color={style.color}
                  fontSize='xs'
                  fontWeight='bold'
                  flexShrink={0}
                >
                  {status === 'done' ? <LuCheck /> : status === 'failed' ? <LuX /> : i + 1}
                </Flex>
                {i < STEPS.length - 1 && (
                  <Box
                    display={{ base: 'none', md: 'block' }}
                    flex='1'
                    h='2px'
                    mx={2}
                    bg={status === 'done' ? 'primary' : 'border.emphasized'}
                  />
                )}
              </Flex>
              <Box minW={0} pr={{ md: 3 }}>
                <Text fontSize='sm' fontWeight={status === 'pending' ? 'normal' : 'bold'} color={status === 'pending' ? 'fg.muted' : 'fg'}>
                  {step.label}
                  {status === 'failed' && (
                    <Text as='span' color='red.fg'>
                      {' '}
                      failed{failureLabel(failure) ? `: ${failureLabel(failure)}` : ''}
                    </Text>
                  )}
                </Text>
                <Text fontSize='xs' color='fg.muted'>
                  {step.hint}
                </Text>
              </Box>
            </Flex>
          )
        })}
      </Flex>
      <Text fontSize='xs' color='fg.muted' mt={4}>
        Drawn from the election’s current state. The hub publishes no time for these steps; the only signed times are
        the voting window and each ballot’s cast time.
      </Text>
    </Box>
  )
}
