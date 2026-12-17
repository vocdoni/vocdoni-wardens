import { describe, expect, it } from 'vitest'
import { DEFAULT_EXPLORER_URL, explorerLinks, resolveExplorerUrl } from './explorer'

describe('resolveExplorerUrl', () => {
  it('prefers the runtime config, then the build value, then localhost', () => {
    expect(resolveExplorerUrl({ runtime: { EXPLORER_URL: 'http://a.test:8080/' }, build: 'http://b.test' })).toBe('http://a.test:8080')
    expect(resolveExplorerUrl({ runtime: { EXPLORER_URL: ' ' }, build: 'https://b.test' })).toBe('https://b.test')
    expect(resolveExplorerUrl({})).toBe(DEFAULT_EXPLORER_URL)
  })

  it('ignores values that are not http(s) URLs', () => {
    expect(resolveExplorerUrl({ runtime: { EXPLORER_URL: 'javascript:alert(1)' }, build: 'not a url' })).toBe(DEFAULT_EXPLORER_URL)
  })
})

describe('explorerLinks', () => {
  it('follows the explorer routes', () => {
    const links = explorerLinks('http://x.test')
    expect(links.ballot('e1', 'd1')).toBe('http://x.test/elections/e1/ballots/d1')
    expect(links.receipt('e1', 'd1')).toBe('http://x.test/verify#e1/d1')
  })
})
