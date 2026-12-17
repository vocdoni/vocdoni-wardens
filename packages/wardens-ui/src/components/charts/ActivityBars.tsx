import { Box, Flex, Table, Text, VisuallyHidden } from '@chakra-ui/react'
import { useState, type KeyboardEvent, type ReactNode } from 'react'
import { count } from '../../utils/format'
import { FONT_MONO, INK_MUTED, vizVar } from './palette'
import type { ResultUnit } from './ResultBars'
import { useWidth } from './useWidth'
import { ViewToggle, type ChartView } from './ViewToggle'

export interface ActivityBucket {
  /** When the bucket starts: an RFC 3339 time, a Date or milliseconds. */
  start: string | number | Date
  count: number
  /** Replaces the default time label. */
  label?: string
}

export interface ActivityBarsProps {
  buckets: ActivityBucket[]
  /** Names the chart: "Ballots received per hour". */
  title: string
  /** A note under the chart, for example where the times come from. */
  caption?: ReactNode
  /** What a bar counts. */
  unit?: ResultUnit
  /** Height of the plot area in pixels. */
  height?: number
  defaultView?: ChartView
  'data-testid'?: string
}

const BALLOTS: ResultUnit = { one: 'ballot', many: 'ballots' }
const M = { top: 10, right: 8, bottom: 22, left: 40 }
const MAX_BAR = 24

const TIME = new Intl.DateTimeFormat('en-GB', {
  day: '2-digit',
  month: 'short',
  hour: '2-digit',
  minute: '2-digit',
  timeZone: 'UTC',
  hour12: false,
})

const bucketLabel = (b: ActivityBucket) => {
  if (b.label) return b.label
  const ms = b.start instanceof Date ? b.start.getTime() : typeof b.start === 'number' ? b.start : Date.parse(b.start)
  return Number.isNaN(ms) ? String(b.start) : `${TIME.format(ms)} UTC`
}

/** The top of the value axis: the largest count rounded up to 1, 2 or 5 times a power of ten. */
export const niceMax = (max: number) => {
  if (max <= 1) return 1
  const pow = 10 ** Math.floor(Math.log10(max))
  const step = [1, 2, 5, 10].find((s) => s * pow >= max) ?? 10
  return step * pow
}

/** Counts per time bucket as thin columns, with a tooltip on hover or arrow keys and a table of the same numbers. */
export const ActivityBars = ({
  buckets,
  title,
  caption,
  unit = BALLOTS,
  height = 140,
  defaultView = 'chart',
  'data-testid': testId = 'activity-bars',
}: ActivityBarsProps) => {
  const [view, setView] = useState<ChartView>(defaultView)
  const [active, setActive] = useState<number>()
  const [ref, width] = useWidth<HTMLDivElement>(640)

  const n = buckets.length
  const top = niceMax(buckets.reduce((max, b) => Math.max(max, b.count), 0))
  const plotW = Math.max(1, width - M.left - M.right)
  const slot = n > 0 ? plotW / n : plotW
  // The 2px taken off each slot is the surface gap between neighbouring bars.
  const barW = Math.max(1, Math.min(MAX_BAR, slot - 2))
  const y = (value: number) => M.top + height - (value / top) * height
  const cx = (i: number) => M.left + slot * i + slot / 2
  const ticks = top >= 2 ? [0, top / 2, top] : [0, top]
  const unitOf = (value: number) => (value === 1 ? unit.one : unit.many)

  const onKeyDown = (e: KeyboardEvent) => {
    if (n === 0) return
    const at = active ?? -1
    const next =
      e.key === 'ArrowRight'
        ? Math.min(n - 1, at + 1)
        : e.key === 'ArrowLeft'
          ? Math.max(0, at === -1 ? n - 1 : at - 1)
          : e.key === 'Home'
            ? 0
            : e.key === 'End'
              ? n - 1
              : undefined
    if (e.key === 'Escape') setActive(undefined)
    if (next === undefined) return
    e.preventDefault()
    setActive(next)
  }

  const table = (
    <Table.Root size='sm' variant='outline' data-testid={`${testId}-table`}>
      <Table.Caption captionSide='top' textAlign='start' p={0} pb={2}>
        {title}
      </Table.Caption>
      <Table.Header>
        <Table.Row>
          <Table.ColumnHeader>Time</Table.ColumnHeader>
          <Table.ColumnHeader textAlign='end' textTransform='capitalize'>
            {unit.many}
          </Table.ColumnHeader>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {buckets.map((b, i) => (
          <Table.Row key={i}>
            <Table.Cell>{bucketLabel(b)}</Table.Cell>
            <Table.Cell textAlign='end' fontFamily='mono'>
              {count(b.count)}
            </Table.Cell>
          </Table.Row>
        ))}
      </Table.Body>
    </Table.Root>
  )

  const shown = active !== undefined ? buckets[active] : undefined
  // Keeps the tooltip inside the chart at both ends.
  const tipLeft = active !== undefined ? Math.min(Math.max(cx(active), 70), Math.max(70, width - 70)) : 0

  return (
    <Box as='figure' m={0} data-testid={testId} data-view={view}>
      <Flex justify='space-between' align='center' gap={3} mb={2}>
        <Text fontSize='sm' fontWeight='medium'>
          {title}
        </Text>
        <ViewToggle view={view} onChange={setView} label={title} testId={`${testId}-toggle`} />
      </Flex>
      {n === 0 ? (
        <Text fontSize='sm' color='fg.muted' py={6} data-testid={`${testId}-empty`}>
          Nothing to show yet.
        </Text>
      ) : view === 'table' ? (
        <Table.ScrollArea maxH='320px'>{table}</Table.ScrollArea>
      ) : (
        <>
          <Box
            ref={ref}
            position='relative'
            role='group'
            tabIndex={0}
            aria-label={`${title}. Use the left and right arrow keys to read each bar.`}
            onKeyDown={onKeyDown}
            onBlur={() => setActive(undefined)}
            onPointerLeave={() => setActive(undefined)}
            borderRadius='xs'
            _focusVisible={{ outline: '2px solid', outlineColor: 'primary', outlineOffset: '2px' }}
            data-testid={`${testId}-plot`}
          >
            <svg width='100%' height={M.top + height + M.bottom} aria-hidden style={{ display: 'block' }}>
              {ticks.map((t) => (
                <g key={t}>
                  <line
                    x1={M.left}
                    x2={width - M.right}
                    y1={y(t)}
                    y2={y(t)}
                    stroke={vizVar(t === 0 ? 'axis' : 'grid')}
                    strokeWidth={1}
                  />
                  <text x={M.left - 6} y={y(t) + 4} textAnchor='end' fontFamily={FONT_MONO} fontSize={11} fill={INK_MUTED}>
                    {count(t)}
                  </text>
                </g>
              ))}
              {buckets.map((b, i) => {
                const h = b.count > 0 ? Math.max(2, M.top + height - y(b.count)) : 0
                const r = Math.min(4, barW / 2, h)
                const x = cx(i) - barW / 2
                const base = M.top + height
                return (
                  <g key={i}>
                    {h > 0 && (
                      <path
                        d={`M ${x} ${base} V ${base - h + r} Q ${x} ${base - h} ${x + r} ${base - h} H ${x + barW - r} Q ${x + barW} ${base - h} ${x + barW} ${base - h + r} V ${base} Z`}
                        fill={vizVar('s1')}
                        opacity={active !== undefined && active !== i ? 0.45 : 1}
                        data-testid={`${testId}-bar`}
                      />
                    )}
                    <rect
                      x={M.left + slot * i}
                      y={M.top}
                      width={slot}
                      height={height}
                      fill='transparent'
                      onPointerEnter={() => setActive(i)}
                      data-testid={`${testId}-hit`}
                    />
                  </g>
                )
              })}
              <text x={M.left} y={M.top + height + 16} fontFamily={FONT_MONO} fontSize={11} fill={INK_MUTED}>
                {bucketLabel(buckets[0])}
              </text>
              {n > 1 && (
                <text
                  x={width - M.right}
                  y={M.top + height + 16}
                  textAnchor='end'
                  fontFamily={FONT_MONO}
                  fontSize={11}
                  fill={INK_MUTED}
                >
                  {bucketLabel(buckets[n - 1])}
                </text>
              )}
            </svg>
            {shown && active !== undefined && (
              <Box
                position='absolute'
                left={`${tipLeft}px`}
                top={`${Math.max(0, y(shown.count) - 8)}px`}
                transform='translate(-50%, -100%)'
                bg='bg.panel'
                border='1px solid'
                borderColor='border.emphasized'
                borderRadius='xs'
                boxShadow='sm'
                px={2}
                py={1}
                pointerEvents='none'
                whiteSpace='nowrap'
                zIndex={1}
                role='status'
                data-testid={`${testId}-tooltip`}
              >
                <Text fontSize='sm' fontFamily='mono' fontWeight='bold'>
                  {count(shown.count)}
                  <Text as='span' fontFamily='body' fontWeight='normal'>{` ${unitOf(shown.count)}`}</Text>
                </Text>
                <Text fontSize='xs' color='fg.muted'>
                  {bucketLabel(shown)}
                </Text>
              </Box>
            )}
          </Box>
          <VisuallyHidden>{table}</VisuallyHidden>
        </>
      )}
      {caption && (
        <Text as='figcaption' fontSize='xs' color='fg.muted' mt={2} data-testid={`${testId}-caption`}>
          {caption}
        </Text>
      )}
    </Box>
  )
}
