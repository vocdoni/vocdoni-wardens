import { describe, expect, it } from 'vitest'
import { describeError, isMixedContent } from '../api/errors'
import { ExplorerApiError, HubDecodeError, HubNetworkError } from '@vocdoni/wardens-sdk'
import { bytes, count, decimal, shortHex, utc } from './format'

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
    const err = new HubNetworkError('/explorer/v1/info', false)
    const http = describeError(err, HUB, 'explorer', 'http:')
    expect(http.detail).toBe(`${HUB} is unreachable, or not a hub that serves this explorer (CORS).`)
    expect(http.hint).toBeUndefined()
    expect(http.hubProblem).toBe(true)
    expect(describeError(err, HUB, 'explorer', 'https:').hint).toMatch(/mixed content/)
  })

  it('knows when mixed content applies', () => {
    expect(isMixedContent('https:', 'http://hub.test:8700')).toBe(true)
    expect(isMixedContent('https:', 'https://hub.test')).toBe(false)
    expect(isMixedContent('https:', 'http://localhost:8700')).toBe(false)
    expect(isMixedContent('http:', 'http://hub.test:8700')).toBe(false)
  })

  it('passes the hub message and code on for API errors', () => {
    const notFound = new ExplorerApiError({ apiCode: 4040, status: 404, detail: 'election not found' })
    const view = describeError(notFound, HUB, 'explorer', 'http:')
    expect(view).toMatchObject({ notFound: true, hubProblem: false, detail: 'election not found (code 4040)' })
    const busy = new ExplorerApiError({ apiCode: 5030, status: 503, detail: 'busy', retryAfter: 1 })
    expect(describeError(busy, HUB, 'explorer', 'http:').title).toBe('The hub is busy')
    const over = new ExplorerApiError({ apiCode: 5031, status: 503, detail: 'over budget' })
    expect(describeError(over, HUB, 'explorer', 'http:').title).toBe('Too much work for the hub')
  })

  it('says the hub did not answer on a timeout, and treats a non-API answer as not a hub', () => {
    expect(describeError(new HubNetworkError('/explorer/v1/info', true), HUB, 'explorer', 'http:')).toMatchObject({
      title: 'The hub did not answer',
      detail: `${HUB} did not answer in time.`,
      hubProblem: true,
    })
    expect(describeError(new HubDecodeError('/explorer/v1/info', 'not JSON'), HUB, 'explorer', 'http:')).toMatchObject({
      title: 'Hub unreachable',
      hubProblem: true,
    })
  })
})
