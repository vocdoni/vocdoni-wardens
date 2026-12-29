import { act, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { renderUi } from '../../test/render'
import { countdownText, relativeTime } from '../../utils/time'
import { RelativeTime } from './RelativeTime'

const NOW = Date.parse('2026-12-17T12:00:00Z')
const MIN = 60_000
const HOUR = 60 * MIN

describe('relative time in words', () => {
  it('picks the unit that fits', () => {
    expect(relativeTime(NOW + 3 * HOUR, NOW)).toBe('in 3 hours')
    expect(relativeTime(NOW - 48 * HOUR, NOW)).toBe('2 days ago')
    expect(relativeTime(NOW - 5 * MIN, NOW)).toBe('5 minutes ago')
    expect(relativeTime(NOW + 10_000, NOW)).toBe('in a moment')
    expect(relativeTime(NOW - 10_000, NOW)).toBe('just now')
    expect(relativeTime(NOW + 60 * 24 * HOUR, NOW)).toBe('in 2 months')
    expect(relativeTime(NOW - 800 * 24 * HOUR, NOW)).toBe('2 years ago')
  })
  it('formats the time left', () => {
    expect(countdownText(51 * HOUR + 5 * MIN)).toBe('2 days 3 h')
    expect(countdownText(3 * HOUR + 4 * MIN)).toBe('3 h 04 min')
    expect(countdownText(14 * MIN + 9_000)).toBe('14 min 09 s')
    expect(countdownText(0)).toBe('')
  })
})

describe('RelativeTime', () => {
  afterEach(() => vi.useRealTimers())

  it('shows the relative words with the exact date as tooltip', () => {
    renderUi(<RelativeTime value='2026-12-17T15:00:00Z' now={NOW} />)
    const time = screen.getByText('in 3 hours')
    expect(time.tagName).toBe('TIME')
    expect(time.getAttribute('title')).toBe('17 Dec 2026, 15:00:00 UTC')
    expect(time.getAttribute('datetime')).toBe('2026-12-17T15:00:00.000Z')
  })
  it('ticks as a countdown and ends', () => {
    vi.useFakeTimers()
    vi.setSystemTime(NOW)
    renderUi(<RelativeTime value={NOW + 2_000} countdown doneLabel='voting has ended' />)
    expect(screen.getByText('0 min 02 s')).toBeTruthy()
    act(() => void vi.advanceTimersByTime(1000))
    expect(screen.getByText('0 min 01 s')).toBeTruthy()
    act(() => void vi.advanceTimersByTime(1000))
    expect(screen.getByText('voting has ended')).toBeTruthy()
  })
  it('shows a placeholder for a value that is not a time', () => {
    renderUi(<RelativeTime value='soon' now={NOW} data-testid='bad' />)
    expect(screen.getByTestId('bad').textContent).toBe('—')
  })
})
