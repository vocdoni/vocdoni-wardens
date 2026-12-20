import { Box, Flex, Table, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { count } from '../../utils/format'
import { percent, vizVar } from './palette'
import { ViewToggle, type ChartView } from './ViewToggle'

export interface ResultRow {
  id: string
  label: string
  description?: string
  value: number
  /** A second count beside the value, in words: "3 did not approve". */
  detail?: string
  /** Marks the row in words and weight. Set it on every tied row, or on none. */
  leader?: boolean
}

export interface ResultUnit {
  one: string
  many: string
}

export interface ResultBarsProps {
  rows: ResultRow[]
  /** Names the results for screen readers, usually the question. */
  title: string
  /** What a value counts: votes for a choice question, points for a ranked one. */
  unit?: ResultUnit
  /** The whole that shares are taken of. Defaults to the sum of the rows. */
  total?: number
  /** False when a share would mislead, as with points: bars then compare rows to the largest one. */
  showShares?: boolean
  /** The words that mark a leading row. */
  leaderLabel?: string
  /** What the table calls a row: "Option", or "Statement" for a yes/no list. */
  rowLabel?: string
  defaultView?: ChartView
  'data-testid'?: string
}

const VOTES: ResultUnit = { one: 'vote', many: 'votes' }
const BAR = 8

/** One question's results as labelled bars, or the same numbers as a table. */
export const ResultBars = ({
  rows,
  title,
  unit = VOTES,
  total,
  showShares = true,
  leaderLabel = 'Most votes',
  rowLabel = 'Option',
  defaultView = 'chart',
  'data-testid': testId = 'result-bars',
}: ResultBarsProps) => {
  const [view, setView] = useState<ChartView>(defaultView)
  const whole = total ?? rows.reduce((sum, r) => sum + r.value, 0)
  const largest = rows.reduce((max, r) => Math.max(max, r.value), 0)
  const unitOf = (value: number) => (value === 1 ? unit.one : unit.many)
  const fill = (value: number) => {
    const of = showShares ? whole : largest
    return of > 0 ? Math.min(100, (value / of) * 100) : 0
  }

  return (
    <Box data-testid={testId} data-view={view}>
      <Flex justify='flex-end' mb={3}>
        <ViewToggle view={view} onChange={setView} label={title} testId={`${testId}-toggle`} />
      </Flex>
      {view === 'chart' ? (
        <Box as='ul' listStyleType='none' m={0} p={0} display='grid' gap={4} aria-label={title}>
          {rows.map((row) => (
            <Box as='li' key={row.id} data-testid={`${testId}-row`} data-option={row.id} data-leader={row.leader || undefined}>
              <Flex justify='space-between' align='baseline' gap={3}>
                <Flex align='baseline' gap={2} wrap='wrap' minW={0}>
                  <Text fontSize='sm' fontWeight={row.leader ? 'bold' : 'medium'} overflowWrap='anywhere'>
                    {row.label}
                  </Text>
                  {row.leader && <Leader label={leaderLabel} testId={`${testId}-leader`} />}
                </Flex>
                <Flex align='baseline' gap={2} flexShrink={0}>
                  <Text fontSize='sm' fontFamily='mono' fontWeight='medium' data-testid={`${testId}-value`}>
                    {count(row.value)}
                    <Text as='span' fontFamily='body' fontWeight='normal' color='fg.muted'>
                      {` ${unitOf(row.value)}`}
                    </Text>
                  </Text>
                  {showShares && (
                    <Text
                      fontSize='sm'
                      fontFamily='mono'
                      color='fg.muted'
                      minW='4ch'
                      textAlign='right'
                      data-testid={`${testId}-share`}
                    >
                      {percent(row.value, whole)}
                    </Text>
                  )}
                </Flex>
              </Flex>
              {row.description && (
                <Text fontSize='xs' color='fg.muted' mt={0.5}>
                  {row.description}
                </Text>
              )}
              {row.detail && (
                <Text fontSize='xs' color='fg.muted' mt={0.5} textAlign='right' data-testid={`${testId}-detail`}>
                  {row.detail}
                </Text>
              )}
              <Box mt={1.5} lineHeight={0}>
                <svg width='100%' height={BAR} aria-hidden data-testid={`${testId}-bar`}>
                  {showShares && <rect width='100%' height={BAR} rx={4} fill={vizVar('grid')} />}
                  {row.value > 0 && (
                    <>
                      <rect width={`${fill(row.value)}%`} height={BAR} rx={4} fill={vizVar('s1')} />
                      {/* Squares the bar's start: only its data end is rounded. */}
                      <rect width={`${Math.min(fill(row.value), 1)}%`} height={BAR} fill={vizVar('s1')} />
                    </>
                  )}
                </svg>
              </Box>
            </Box>
          ))}
        </Box>
      ) : (
        <Table.ScrollArea>
          <Table.Root size='sm' variant='outline' aria-label={title} data-testid={`${testId}-table`}>
            <Table.Header>
              <Table.Row>
                <Table.ColumnHeader>{rowLabel}</Table.ColumnHeader>
                <Table.ColumnHeader textAlign='end' textTransform='capitalize'>
                  {unit.many}
                </Table.ColumnHeader>
                {showShares && <Table.ColumnHeader textAlign='end'>Share</Table.ColumnHeader>}
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {rows.map((row) => (
                <Table.Row key={row.id} data-testid={`${testId}-row`} data-option={row.id} data-leader={row.leader || undefined}>
                  <Table.Cell>
                    <Flex align='baseline' gap={2} wrap='wrap'>
                      <Text fontWeight={row.leader ? 'bold' : 'medium'}>{row.label}</Text>
                      {row.leader && <Leader label={leaderLabel} testId={`${testId}-leader`} />}
                    </Flex>
                    {row.description && (
                      <Text fontSize='xs' color='fg.muted'>
                        {row.description}
                      </Text>
                    )}
                    {row.detail && (
                      <Text fontSize='xs' color='fg.muted' data-testid={`${testId}-detail`}>
                        {row.detail}
                      </Text>
                    )}
                  </Table.Cell>
                  <Table.Cell textAlign='end' fontFamily='mono' data-testid={`${testId}-value`}>
                    {count(row.value)}
                  </Table.Cell>
                  {showShares && (
                    <Table.Cell textAlign='end' fontFamily='mono' data-testid={`${testId}-share`}>
                      {percent(row.value, whole)}
                    </Table.Cell>
                  )}
                </Table.Row>
              ))}
            </Table.Body>
          </Table.Root>
        </Table.ScrollArea>
      )}
    </Box>
  )
}

const Leader = ({ label, testId }: { label: string; testId: string }) => (
  <Box
    as='span'
    fontSize='xs'
    fontWeight='medium'
    px={2}
    py='1px'
    borderRadius='full'
    border='1px solid'
    borderColor='border.emphasized'
    whiteSpace='nowrap'
    data-testid={testId}
  >
    {label}
  </Box>
)
