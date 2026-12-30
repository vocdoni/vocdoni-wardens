import { Box, type BoxProps } from '@chakra-ui/react'
import { useEffect, useState } from 'react'
import { utc } from '../../utils/format'
import { countdownText, relativeTime, toMs } from '../../utils/time'

export interface RelativeTimeProps extends Omit<BoxProps, 'children'> {
  /** The moment: an RFC 3339 time, a Date or milliseconds. */
  value: string | number | Date | null | undefined
  /** Shows the time left, ticking each second, instead of "in 3 hours". */
  countdown?: boolean
  /** What a countdown shows once the moment has passed. */
  doneLabel?: string
  /** A fixed clock in milliseconds. It stops the ticking: for tests and static pages. */
  now?: number
}

/** A moment in relative words, with the exact UTC date as its tooltip. */
export const RelativeTime = ({ value, countdown = false, doneLabel = 'ended', now, ...rest }: RelativeTimeProps) => {
  const [clock, setClock] = useState(() => now ?? Date.now())
  useEffect(() => {
    if (now !== undefined) return setClock(now)
    setClock(Date.now())
    const timer = setInterval(() => setClock(Date.now()), countdown ? 1000 : 30_000)
    return () => clearInterval(timer)
  }, [now, countdown])

  const ms = toMs(value)
  // Past this bound a Date cannot be formatted.
  if (!(Math.abs(ms) <= 8.64e15)) return <Box as='span' {...rest}>—</Box>
  const absolute = utc(new Date(ms).toISOString())
  const text = countdown ? countdownText(ms - clock) || doneLabel : relativeTime(ms, clock)
  return (
    <Box
      as='time'
      title={absolute}
      // Equal-width digits keep a ticking countdown from shifting the text after it.
      fontVariantNumeric={countdown ? 'tabular-nums' : undefined}
      whiteSpace='nowrap'
      {...rest}
      {...{ dateTime: new Date(ms).toISOString() }}
      data-relative-time={countdown ? 'countdown' : 'relative'}
    >
      {text}
    </Box>
  )
}
