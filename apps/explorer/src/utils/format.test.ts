import { describe, expect, it } from 'vitest'
import { describeError, isMixedContent } from '~api/errors'
import { WardensApiError, WardensNetworkError } from '@vocdoni/wardens-sdk'
import { bytes, count, decimal, shortHex, utc } from '~utils/format'

describe('decimal-string formatting', () => {
  it('keeps u64 values exact', () => {
    expect(decimal('76861433640456465')).toBe('76,861,433,640,456,465')
    expect(decimal('18446744073709551615')).toBe('18,446,744,073,709,551,615')
    expect(decimal('76861433640456465').replace(/,/g, '')).toBe('76861433640456465')
    // What a Number-based formatter would have shown.
    expect(Number('76861433640456465').toLocaleString('en-US')).not.toBe('76,861,433,640,456,465')
  })

  it('shows small values plainly and never rewrites text that is not a decimal string', () => {
    expect(decimal('0')).toBe('0')
    expect(decimal('999')).toBe('999')
    expect(decimal('1000')).toBe('1,000')
    expect(decimal('1e3')).toBe('1e3')
    expect(decimal('007')).toBe('007')
  })

  it('formats counts, sizes, ids and signed times', () => {
    expect(count(250000)).toBe('250,000')
    expect(count(undefined)).toBe('—')
    expect(bytes(512)).toBe('512 B')
    expect(bytes(189_400)).toBe('185.0 kB')
    expect(shortHex('ab'.repeat(32))).toBe('abababab…ababab')
    expect(utc('2026-12-16T05:00:00Z')).toBe('16 Dec 2026, 05:00:00 UTC')
    expect(utc('nonsense')).toBe('—')
  })
})

describe('error wording', () => {
  const HUB = 'http://hub.test:8700'

  it('says unreachable-or-CORS for a failed fetch, with the mixed-content hint on https', () => {
    const err = new WardensNetworkError('unreachable', `${HUB}/explorer/v1/info`)
    const http = describeError(err, HUB, 'http:')
    expect(http.detail).toBe(`${HUB} is unreachable, or not a hub that serves the explorer (CORS).`)
    expect(http.hint).toBeUndefined()
    expect(http.hubProblem).toBe(true)
    expect(describeError(err, HUB, 'https:').hint).toMatch(/mixed content/)
  })

  it('knows when mixed content applies', () => {
    expect(isMixedContent('https:', 'http://hub.test:8700')).toBe(true)
    expect(isMixedContent('https:', 'https://hub.test')).toBe(false)
    expect(isMixedContent('https:', 'http://localhost:8700')).toBe(false)
    expect(isMixedContent('http:', 'http://hub.test:8700')).toBe(false)
  })

  it('passes the hub message and code on for API errors', () => {
    const view = describeError(new WardensApiError('election not found', 4040, 404), HUB, 'http:')
    expect(view).toMatchObject({ notFound: true, hubProblem: false, detail: 'election not found (code 4040)' })
    expect(describeError(new WardensApiError('busy', 5030, 503, 1), HUB, 'http:').title).toBe('The hub is busy')
  })
})
