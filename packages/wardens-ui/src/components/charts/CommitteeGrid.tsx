import { Box, Flex, Grid, Text } from '@chakra-ui/react'
import type { ReactNode } from 'react'
import type { IconType } from 'react-icons'
import { LuCircleCheck, LuCircleDashed, LuCircleMinus, LuCircleX, LuClock } from 'react-icons/lu'
import { Link as RouterLink } from 'react-router'
import { INK, vizVar, type VizColor } from './palette'

export type MemberStatus = 'good' | 'waiting' | 'problem' | 'offline' | 'unknown'

export interface CommitteeMember {
  id: string
  /** The warden's name, or a short id when it has none. */
  label: string
  status: MemberStatus
  /** The state in words, always shown beside the icon: "Sum published", "Offline". */
  statusLabel: string
  /** One more line of facts about this warden. */
  detail?: ReactNode
  /** Router path that the cell links to. */
  to?: string
}

export interface CommitteeGridProps {
  /** The ν wardens of the committee, in index order. */
  members: CommitteeMember[]
  /** θ: how many wardens together can open the total. */
  threshold: number
  /** Makes each cell without a `to` a button. */
  onSelect?: (id: string) => void
  /** Replaces the sentence that explains θ of ν. */
  summary?: ReactNode
  'data-testid'?: string
}

const LOOK: Record<MemberStatus, { icon: IconType; color: VizColor }> = {
  good: { icon: LuCircleCheck, color: 'good' },
  waiting: { icon: LuClock, color: 'warning' },
  problem: { icon: LuCircleX, color: 'critical' },
  offline: { icon: LuCircleMinus, color: 'neutral' },
  unknown: { icon: LuCircleDashed, color: 'neutral' },
}

const PIP = 14

/** The committee as one cell per warden, under a picture of how many of them it takes to open the total. */
export const CommitteeGrid = ({
  members,
  threshold,
  onSelect,
  summary,
  'data-testid': testId = 'committee-grid',
}: CommitteeGridProps) => {
  const n = members.length
  return (
    <Box data-testid={testId} data-committee={n} data-threshold={threshold}>
      <Flex align='center' gap={3} wrap='wrap' mb={3}>
        <svg
          width={n * (PIP + 4)}
          height={PIP + 2}
          role='img'
          aria-label={`${threshold} of ${n}`}
          data-testid={`${testId}-threshold`}
          style={{ flexShrink: 0 }}
        >
          {members.map((m, i) => (
            <circle
              key={m.id}
              cx={i * (PIP + 4) + PIP / 2 + 1}
              cy={PIP / 2 + 1}
              r={PIP / 2 - 1}
              fill={i < threshold ? INK : 'none'}
              stroke={INK}
              strokeWidth={1.5}
            />
          ))}
        </svg>
        <Text fontSize='sm' color='fg.muted' flex='1' minW='220px' data-testid={`${testId}-summary`}>
          {summary ?? (
            <>
              Any{' '}
              <Text as='span' fontFamily='mono' fontWeight='bold' color='fg'>
                {threshold}
              </Text>{' '}
              of these{' '}
              <Text as='span' fontFamily='mono' fontWeight='bold' color='fg'>
                {n}
              </Text>{' '}
              wardens together can open the totals. A smaller group cannot.
            </>
          )}
        </Text>
      </Flex>
      <Grid as='ul' listStyleType='none' m={0} p={0} gap={2} templateColumns='repeat(auto-fill, minmax(150px, 1fr))'>
        {members.map((m, i) => {
          const look = LOOK[m.status]
          const Icon = look.icon
          const body = (
            <>
              <Flex align='baseline' gap={2}>
                <Text fontSize='xs' fontFamily='mono' color='fg.muted'>
                  {i + 1}
                </Text>
                <Text fontSize='sm' fontWeight='bold' truncate title={m.label}>
                  {m.label}
                </Text>
              </Flex>
              <Flex align='center' gap={1.5} mt={1}>
                <Box fontSize='16px' lineHeight={1} flexShrink={0} style={{ color: vizVar(look.color) }} aria-hidden>
                  <Icon />
                </Box>
                <Text fontSize='xs'>{m.statusLabel}</Text>
              </Flex>
              {m.detail && (
                <Text as='div' fontSize='xs' color='fg.muted' mt={1}>
                  {m.detail}
                </Text>
              )}
            </>
          )
          const interactive = {
            display: 'block',
            w: 'full',
            h: 'full',
            p: 3,
            textAlign: 'start',
            color: 'inherit',
            textDecoration: 'none',
            borderRadius: 'sm',
            cursor: 'pointer',
            _hover: { bg: 'bg.muted' },
            _focusVisible: { outline: '2px solid', outlineColor: 'primary', outlineOffset: '2px' },
          } as const
          return (
            <Box
              as='li'
              key={m.id}
              border='1px solid'
              borderColor='border'
              borderRadius='sm'
              minW={0}
              data-testid={`${testId}-cell`}
              data-warden={m.id}
              data-status={m.status}
            >
              {m.to ? (
                <Box asChild {...interactive}>
                  <RouterLink to={m.to}>{body}</RouterLink>
                </Box>
              ) : onSelect ? (
                <Box as='button' {...interactive} onClick={() => onSelect(m.id)}>
                  {body}
                </Box>
              ) : (
                <Box p={3}>{body}</Box>
              )}
            </Box>
          )
        })}
      </Grid>
    </Box>
  )
}
