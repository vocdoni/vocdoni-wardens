import { Box } from '@chakra-ui/react'
import type { ReactNode } from 'react'
import { FONT_BODY, INK, INK_MUTED, SURFACE, vizVar } from './palette'
import { useWidth } from './useWidth'

export interface HowItWorksProps {
  /** θ: how many wardens together open the total. Give it with `committee` to show real numbers. */
  threshold?: number
  /** ν: how many wardens guard the election. */
  committee?: number
  'data-testid'?: string
}

const ICON = 56
const LINE = 18
// A safe width per character of the 13px body text: SVG text cannot wrap itself.
const CHAR = 7.5
// Below this width the four stages stack, so the text keeps its size on a phone.
const WIDE = 640

/** Breaks text into lines of at most `max` characters, at spaces. */
export const wrapText = (text: string, max: number) => {
  const lines: string[] = []
  for (const word of text.split(' ')) {
    const last = lines[lines.length - 1]
    if (last !== undefined && last.length + 1 + word.length <= max) lines[lines.length - 1] = `${last} ${word}`
    else lines.push(word)
  }
  return lines
}

const stroke = { fill: 'none', stroke: INK, strokeWidth: 1.75, strokeLinecap: 'round', strokeLinejoin: 'round' } as const

const VoterIcon = () => (
  <>
    <circle cx={24} cy={16} r={8} {...stroke} />
    <path d='M8 46 C8 32 40 32 40 46' {...stroke} />
    <rect x={32} y={32} width={22} height={15} rx={2} {...stroke} fill={SURFACE} stroke={vizVar('s1')} />
    <path d='M33 34 L43 41 L53 34' {...stroke} stroke={vizVar('s1')} />
  </>
)

const HubIcon = () => (
  <>
    {[7, 23, 39].map((y) => (
      <g key={y}>
        <rect x={9} y={y} width={38} height={11} rx={3} {...stroke} />
        <circle cx={16} cy={y + 5.5} r={1.5} fill={INK} />
      </g>
    ))}
  </>
)

const WardensIcon = ({ threshold, committee }: { threshold: number; committee: number }) => {
  const n = Math.min(Math.max(committee, 1), 12)
  const r = n <= 6 ? 6 : n <= 9 ? 4.5 : 3.5
  return (
    <>
      {Array.from({ length: n }, (_, i) => {
        const a = (i / n) * 2 * Math.PI - Math.PI / 2
        const filled = i < threshold
        return (
          <circle
            key={i}
            cx={28 + 19 * Math.cos(a)}
            cy={28 + 19 * Math.sin(a)}
            r={r}
            fill={filled ? vizVar('s1') : 'none'}
            stroke={filled ? vizVar('s1') : INK}
            strokeWidth={1.75}
          />
        )
      })}
    </>
  )
}

const ResultIcon = () => (
  <>
    <path d='M6 48 H44' {...stroke} />
    <rect x={10} y={32} width={8} height={16} rx={1.5} {...stroke} />
    <rect x={22} y={20} width={8} height={28} rx={1.5} {...stroke} />
    <rect x={34} y={28} width={8} height={20} rx={1.5} {...stroke} />
    <circle cx={44} cy={14} r={9} {...stroke} fill={SURFACE} />
    <path d='M39.5 14 L43 17.5 L48.5 10.5' {...stroke} />
  </>
)

const Arrow = ({ x1, y1, x2, y2 }: { x1: number; y1: number; x2: number; y2: number }) => {
  const down = x1 === x2
  const head = down ? `M${x2 - 4} ${y2 - 6} L${x2} ${y2} L${x2 + 4} ${y2 - 6}` : `M${x2 - 6} ${y2 - 4} L${x2} ${y2} L${x2 - 6} ${y2 + 4}`
  return (
    <g {...stroke} stroke={vizVar('axis')} strokeWidth={1.5}>
      <path d={`M${x1} ${y1} L${x2} ${y2}`} />
      <path d={head} />
    </g>
  )
}

/** How a vote travels: voter, hub, wardens, result. One row on a wide screen, stacked on a phone. */
export const HowItWorks = ({ threshold, committee, 'data-testid': testId = 'how-it-works' }: HowItWorksProps) => {
  const [ref, width] = useWidth<HTMLDivElement>(720)
  const known = threshold !== undefined && committee !== undefined && threshold > 0 && committee >= threshold
  const theta = known ? threshold : 3
  const nu = known ? committee : 5

  const stages: { id: string; title: string; text: string; icon: ReactNode }[] = [
    {
      id: 'voter',
      title: 'Voter',
      text: 'Seals the ballot on their own device. Nobody else can read it.',
      icon: <VoterIcon />,
    },
    {
      id: 'hub',
      title: 'Hub',
      text: 'Logs every sealed ballot in batches. It cannot open them.',
      icon: <HubIcon />,
    },
    {
      id: 'wardens',
      title: 'Wardens',
      text: known
        ? `Each holds one share of every ballot. Any ${theta} of the ${nu} together open the totals, never a single ballot.`
        : 'Each holds one share of every ballot. A set number of them (θ of ν) together open the totals, never a single ballot.',
      icon: <WardensIcon threshold={theta} committee={nu} />,
    },
    {
      id: 'result',
      title: 'Result',
      text: 'Only the total is published. Anyone can re-check it.',
      icon: <ResultIcon />,
    },
  ]
  const links = ['sealed ballot', 'one share each', 'total only']
  const label = `How it works. ${stages.map((s) => `${s.title}: ${s.text}`).join(' ')}`
  const wide = width >= WIDE

  const title = { fontFamily: FONT_BODY, fontSize: 15, fontWeight: 600, fill: INK } as const
  const body = { fontFamily: FONT_BODY, fontSize: 13, fill: INK_MUTED } as const
  const note = { fontFamily: FONT_BODY, fontSize: 12, fill: INK_MUTED } as const

  let height: number
  let content: ReactNode
  if (wide) {
    const col = width / stages.length
    const cy = 20 + ICON / 2
    const wrapped = stages.map((s) => wrapText(s.text, Math.floor((col - 20) / CHAR)))
    height = cy + ICON / 2 + 46 + Math.max(...wrapped.map((l) => l.length)) * LINE
    content = stages.map((s, i) => {
      const cx = col * i + col / 2
      return (
        <g key={s.id} data-stage={s.id}>
          <g transform={`translate(${cx - ICON / 2} ${cy - ICON / 2})`}>{s.icon}</g>
          {i < links.length && (
            <>
              <Arrow x1={cx + ICON / 2 + 6} y1={cy} x2={cx + col - ICON / 2 - 6} y2={cy} />
              <text x={cx + col / 2} y={cy - 10} textAnchor='middle' {...note}>
                {links[i]}
              </text>
            </>
          )}
          <text x={cx} y={cy + ICON / 2 + 24} textAnchor='middle' {...title}>
            {s.title}
          </text>
          {wrapped[i].map((line, k) => (
            <text key={k} x={cx} y={cy + ICON / 2 + 46 + k * LINE} textAnchor='middle' {...body}>
              {line}
            </text>
          ))}
        </g>
      )
    })
  } else {
    const textX = ICON + 20
    const gap = 36
    const max = Math.max(12, Math.floor((width - textX - 4) / CHAR))
    let y = 4
    const rows = stages.map((s) => {
      const lines = wrapText(s.text, max)
      const top = y
      const rowH = Math.max(ICON, 30 + lines.length * LINE)
      y += rowH + gap
      return { ...s, lines, top, rowH }
    })
    height = y - gap + 4
    content = rows.map((s, i) => (
      <g key={s.id} data-stage={s.id}>
        <g transform={`translate(4 ${s.top})`}>{s.icon}</g>
        <text x={textX} y={s.top + 16} {...title}>
          {s.title}
        </text>
        {s.lines.map((line, k) => (
          <text key={k} x={textX} y={s.top + 38 + k * LINE} {...body}>
            {line}
          </text>
        ))}
        {i < links.length && (
          <>
            <Arrow x1={4 + ICON / 2} y1={s.top + ICON + 6} x2={4 + ICON / 2} y2={s.top + s.rowH + gap - 6} />
            <text x={4 + ICON / 2 + 12} y={s.top + s.rowH + gap - 12} {...note}>
              {links[i]}
            </text>
          </>
        )}
      </g>
    ))
  }

  return (
    <Box ref={ref} w='full' data-testid={testId} data-layout={wide ? 'row' : 'stack'}>
      <svg width='100%' height={height} role='img' aria-label={label} style={{ display: 'block' }}>
        {content}
      </svg>
    </Box>
  )
}
