import { Box, Text } from '@chakra-ui/react'
import { count } from '../../utils/format'
import { FONT_BODY, INK, percent, vizVar } from './palette'

export interface GaugeProps {
  /** How many so far, for example the people who voted. */
  value: number
  /** Out of how many, for example the people who can vote. */
  total: number
  /** What the gauge measures, in sentence case: "Turnout". */
  label: string
  /** What is counted, in lower case: "voters". Shown as "120 of 300 voters". */
  unit?: string
  /** Width in pixels. */
  size?: number
  'data-testid'?: string
}

const STROKE = 12

/** A half ring that fills with the share reached, the percentage in the centre and the exact numbers below. */
export const Gauge = ({ value, total, label, unit, size = 200, 'data-testid': testId = 'gauge' }: GaugeProps) => {
  const known = total > 0
  const share = known ? Math.min(1, Math.max(0, value / total)) : 0
  const r = size / 2 - STROKE / 2 - 2
  const cx = size / 2
  const cy = r + STROKE / 2 + 2
  const half = Math.PI * r
  const arc = `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`
  const text = known ? percent(value, total) : 'No data'
  const exact = `${count(value)} of ${count(total)}${unit ? ` ${unit}` : ''}`

  return (
    <Box
      display='inline-flex'
      flexDirection='column'
      alignItems='center'
      role='meter'
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={known ? total : 0}
      aria-valuenow={known ? Math.min(value, total) : 0}
      aria-valuetext={known ? `${text}, ${exact}` : 'No data'}
      data-testid={testId}
    >
      <svg width={size} height={cy + STROKE / 2 + 2} viewBox={`0 0 ${size} ${cy + STROKE / 2 + 2}`} aria-hidden>
        <path d={arc} fill='none' stroke={vizVar('track')} strokeWidth={STROKE} strokeLinecap='round' />
        {share > 0 && (
          <path
            d={arc}
            fill='none'
            stroke={vizVar('s1')}
            strokeWidth={STROKE}
            strokeLinecap='round'
            strokeDasharray={`${(half * share).toFixed(2)} ${half.toFixed(2)}`}
          />
        )}
        <text
          x={cx}
          y={cy - 6}
          textAnchor='middle'
          fontFamily={FONT_BODY}
          fontSize={known ? size * 0.19 : size * 0.1}
          fontWeight={600}
          fill={INK}
          data-testid={`${testId}-percent`}
        >
          {text}
        </text>
      </svg>
      <Text fontSize='sm' fontWeight='medium' mt={1}>
        {label}
      </Text>
      {known && (
        <Text fontSize='xs' color='fg.muted' fontVariantNumeric='tabular-nums' data-testid={`${testId}-exact`}>
          {exact}
        </Text>
      )}
    </Box>
  )
}
