const LOCAL = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' })

/** A moment in the reader's own time zone: "18 Dec 2026, 14:30". */
export const localTime = (value: string | number | Date | undefined | null): string => {
  const ms = value instanceof Date ? value.getTime() : typeof value === 'number' ? value : value ? Date.parse(value) : NaN
  return Number.isNaN(ms) ? 'the end of voting' : LOCAL.format(ms)
}

/** A verification code in groups, so the eye can compare it; copying always takes the plain code. */
export const groupCode = (code: string, size = 5): string[] => code.match(new RegExp(`.{1,${size}}`, 'g')) ?? []

/** A committee's size in the words the explorer uses for it. */
export const committeeText = (theta: number | string, nu: number | string): string => `${theta} of ${nu} wardens needed to open the totals`

/** Why a new vote is not open yet, in one sentence for organizer and voter alike. */
export const GETTING_READY = 'The wardens are preparing their keys; voting opens in about a minute.'

/** What closing now leaves out: the listed voters without a ballot. `undefined` when all have voted. */
export const notVotedText = (voted: number, size: number): string | undefined => {
  const missing = size - voted
  if (missing <= 0) return undefined
  return `${missing} of ${size} ${size === 1 ? 'person' : 'people'} on the list ${missing === 1 ? 'has' : 'have'} not voted yet. Close anyway?`
}
