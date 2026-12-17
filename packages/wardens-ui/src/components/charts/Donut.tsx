import { Box, Flex, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { count } from '../../utils/format'
import { FONT_BODY, INK, INK_MUTED, percent, seriesColor, vizVar, type VizColor } from './palette'

export interface DonutSegment {
  id: string
  label: string
  value: number
  /** Defaults to the series colour at this position. Use a state colour only when the part means a state. */
  color?: VizColor
}

export interface DonutProps {
  segments: DonutSegment[]
  /** What the centre number counts, in lower case: "elections". */
  totalLabel: string
  /** A sentence naming the chart for screen readers. Defaults to the total and its label. */
  title?: string
  /** Outer diameter in pixels. */
  size?: number
  'data-testid'?: string
}

const RING = 14
// The surface gap between two parts, in pixels along the ring.
const GAP = 2

const point = (c: number, r: number, turn: number) => {
  const a = turn * 2 * Math.PI - Math.PI / 2
  return `${(c + r * Math.cos(a)).toFixed(2)} ${(c + r * Math.sin(a)).toFixed(2)}`
}

/** Parts of a whole as a thin ring, with the total in the centre and every number in the legend. */
export const Donut = ({ segments, totalLabel, title, size = 168, 'data-testid': testId = 'donut' }: DonutProps) => {
  const [active, setActive] = useState<string>()
  const parts = segments.map((s, i) => ({ ...s, value: Math.max(0, s.value), color: s.color ?? seriesColor(i) }))
  const total = parts.reduce((sum, s) => sum + s.value, 0)
  const drawn = parts.filter((s) => s.value > 0)
  const c = size / 2
  const r = c - RING / 2 - 2
  const gap = drawn.length > 1 ? GAP / (2 * Math.PI * r) : 0

  let from = 0
  const arcs = drawn.map((s) => {
    const share = s.value / total
    const start = from + gap / 2
    const end = Math.max(start, from + share - gap / 2)
    from += share
    return { ...s, start, end, share }
  })

  return (
    <Flex align='center' gap={5} wrap='wrap' data-testid={testId}>
      <Box flexShrink={0} lineHeight={0}>
        <svg
          width={size}
          height={size}
          viewBox={`0 0 ${size} ${size}`}
          role='img'
          aria-label={title ?? `${count(total)} ${totalLabel}. The list beside the chart gives each part.`}
        >
          {total === 0 && <circle cx={c} cy={c} r={r} fill='none' stroke={vizVar('grid')} strokeWidth={RING} />}
          {arcs.map((a) =>
            a.share >= 1 ? (
              <circle key={a.id} cx={c} cy={c} r={r} fill='none' stroke={vizVar(a.color)} strokeWidth={RING} />
            ) : (
              <path
                key={a.id}
                d={`M ${point(c, r, a.start)} A ${r} ${r} 0 ${a.end - a.start > 0.5 ? 1 : 0} 1 ${point(c, r, a.end)}`}
                fill='none'
                stroke={vizVar(a.color)}
                strokeWidth={active === a.id ? RING + 4 : RING}
                opacity={active && active !== a.id ? 0.45 : 1}
                onPointerEnter={() => setActive(a.id)}
                onPointerLeave={() => setActive(undefined)}
                data-testid={`${testId}-arc`}
              >
                <title>{`${a.label}: ${count(a.value)} (${percent(a.value, total)})`}</title>
              </path>
            )
          )}
          <text
            x={c}
            y={c + 2}
            textAnchor='middle'
            fontFamily={FONT_BODY}
            fontSize={size * 0.2}
            fontWeight={600}
            fill={INK}
            data-testid={`${testId}-total`}
          >
            {count(total)}
          </text>
          <text x={c} y={c + 22} textAnchor='middle' fontFamily={FONT_BODY} fontSize={12} fill={INK_MUTED}>
            {totalLabel}
          </text>
        </svg>
      </Box>
      <Box as='ul' listStyleType='none' flex='1' minW='170px' m={0} p={0} data-testid={`${testId}-legend`}>
        {parts.map((s) => (
          <Flex
            as='li'
            key={s.id}
            align='center'
            gap={2}
            py={1}
            px={1}
            borderRadius='xs'
            bg={active === s.id ? 'bg.muted' : undefined}
            onPointerEnter={() => setActive(s.id)}
            onPointerLeave={() => setActive(undefined)}
            data-testid={`${testId}-legend-item`}
            data-segment={s.id}
          >
            <Box boxSize='10px' borderRadius='3px' flexShrink={0} style={{ background: vizVar(s.color) }} aria-hidden />
            <Text fontSize='sm' flex='1' minW={0}>
              {s.label}
            </Text>
            <Text fontSize='sm' fontFamily='mono' fontWeight='medium'>
              {count(s.value)}
            </Text>
            <Text fontSize='xs' fontFamily='mono' color='fg.muted' minW='4ch' textAlign='right'>
              {percent(s.value, total)}
            </Text>
          </Flex>
        ))}
      </Box>
    </Flex>
  )
}
