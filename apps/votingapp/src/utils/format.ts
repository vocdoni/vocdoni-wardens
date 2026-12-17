import { formatDecimal, isDecimalString } from '@vocdoni/wardens-sdk'

/** Abbreviates a long hex identifier for display only: never for a copy button or a route. */
export const shortHex = (value?: string | null, left = 8, right = 6) => {
  if (!value) return '—'
  if (value.length <= left + right + 1) return value
  return `${value.slice(0, left)}…${value.slice(-right)}`
}

/** Groups a decimal string's digits without ever making it a number; other text is shown as is. */
export const decimal = (value: string) => (isDecimalString(value) ? formatDecimal(value) : value)

/** A count as text. Counts are JSON numbers below 2^53, so the locale formatter is exact. */
export const count = (value: number | undefined | null) => (typeof value === 'number' ? value.toLocaleString('en-US') : '—')

const DATE = new Intl.DateTimeFormat('en-GB', {
  year: 'numeric',
  month: 'short',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  timeZone: 'UTC',
  hour12: false,
})

/** An RFC 3339 time in UTC, the zone the protocol signs in, so every reader sees the same text. */
export const utc = (value?: string | null) => {
  const ms = value ? Date.parse(value) : NaN
  return Number.isNaN(ms) ? '—' : `${DATE.format(ms)} UTC`
}

export const bytes = (value: number | null | undefined) => {
  if (typeof value !== 'number') return '—'
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} kB`
  return `${(value / (1024 * 1024)).toFixed(1)} MB`
}

export const plural = (n: number, one: string, many = `${one}s`) => `${count(n)} ${n === 1 ? one : many}`
