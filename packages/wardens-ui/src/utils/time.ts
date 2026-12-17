const RELATIVE = new Intl.RelativeTimeFormat('en', { numeric: 'always' })

const MINUTE = 60_000
const HOUR = 60 * MINUTE
const DAY = 24 * HOUR

/** Milliseconds of a time given as RFC 3339 text, a Date or milliseconds; NaN when it is not a time. */
export const toMs = (value: string | number | Date | null | undefined) =>
  value instanceof Date ? value.getTime() : typeof value === 'number' ? value : value ? Date.parse(value) : NaN

/** A time relative to `now` in words: "in 3 hours", "2 days ago". */
export const relativeTime = (target: number, now: number) => {
  const diff = target - now
  const abs = Math.abs(diff)
  if (abs < 45_000) return diff >= 0 ? 'in a moment' : 'just now'
  const steps: [number, number, Intl.RelativeTimeFormatUnit][] = [
    [45 * MINUTE, MINUTE, 'minute'],
    [22 * HOUR, HOUR, 'hour'],
    [26 * DAY, DAY, 'day'],
    [320 * DAY, 30 * DAY, 'month'],
    [Infinity, 365 * DAY, 'year'],
  ]
  const [, size, unit] = steps.find(([limit]) => abs < limit)!
  return RELATIVE.format(Math.sign(diff) * Math.max(1, Math.round(abs / size)), unit)
}

const two = (n: number) => String(n).padStart(2, '0')

/** The time left as a ticking readout: "2 days 3 h", "3 h 14 min", "14 min 09 s". Empty when none is left. */
export const countdownText = (msLeft: number) => {
  if (!(msLeft > 0)) return ''
  const s = Math.floor(msLeft / 1000)
  const days = Math.floor(s / 86_400)
  const hours = Math.floor((s % 86_400) / 3600)
  const minutes = Math.floor((s % 3600) / 60)
  if (days > 0) return `${days} ${days === 1 ? 'day' : 'days'} ${hours} h`
  if (hours > 0) return `${hours} h ${two(minutes)} min`
  return `${minutes} min ${two(s % 60)} s`
}
