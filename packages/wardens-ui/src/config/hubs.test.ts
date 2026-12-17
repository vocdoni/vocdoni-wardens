import { describe, expect, it } from 'vitest'
import { DEFAULT_HUB_URL, defaultHubUrl, parseHubs, readHubSources, resolveHubUrl, resolveHubs } from './hubs'
import { TEST_KEYS } from '../test/app'

describe('hub URL precedence', () => {
  const all = {
    stored: 'http://stored.test:1',
    runtime: { HUB_URL: 'http://runtime.test:2', HUBS: 'R=http://preset.test:3' },
    buildHubUrl: 'http://build.test:4',
    buildHubs: 'B=http://build-preset.test:5',
  }

  it('takes the reader setting, then runtime config, then the build default, then localhost', () => {
    expect(resolveHubUrl(all)).toBe('http://stored.test:1')
    expect(resolveHubUrl({ ...all, stored: null })).toBe('http://runtime.test:2')
    expect(resolveHubUrl({ ...all, stored: null, runtime: { HUBS: all.runtime.HUBS } })).toBe('http://preset.test:3')
    expect(resolveHubUrl({ buildHubUrl: all.buildHubUrl, buildHubs: all.buildHubs })).toBe('http://build.test:4')
    expect(resolveHubUrl({ buildHubs: all.buildHubs })).toBe('http://build-preset.test:5')
    expect(resolveHubUrl({})).toBe(DEFAULT_HUB_URL)
    expect(DEFAULT_HUB_URL).toBe('http://localhost:8700')
  })

  it('skips an invalid value instead of using it', () => {
    expect(resolveHubUrl({ ...all, stored: 'javascript:alert(1)' })).toBe('http://runtime.test:2')
    expect(resolveHubUrl({ stored: 'not a url', runtime: { HUB_URL: 'ftp://x' }, buildHubUrl: '' })).toBe(DEFAULT_HUB_URL)
  })

  it('normalises the spelling, so one hub has one key', () => {
    expect(resolveHubUrl({ stored: ' HTTP://Hub.Test:8700/ ' })).toBe('http://hub.test:8700')
  })

  it('resets to the configured default, ignoring the reader setting', () => {
    expect(defaultHubUrl(all)).toBe('http://runtime.test:2')
  })

  it('never reads the hub from the page address', () => {
    window.history.replaceState(null, '', '/?hub=http://evil.test&hubUrl=http://evil.test&HUB_URL=http://evil.test#http://evil.test')
    const sources = readHubSources(TEST_KEYS.hub)
    expect(JSON.stringify(sources)).not.toContain('evil.test')
    expect(resolveHubUrl(sources)).toBe(DEFAULT_HUB_URL)

    window.localStorage.setItem(TEST_KEYS.hub, 'http://mine.test:9')
    window.__RUNTIME_CONFIG__ = { HUB_URL: 'http://runtime.test:2' }
    expect(resolveHubUrl(readHubSources(TEST_KEYS.hub))).toBe('http://mine.test:9')
    window.localStorage.removeItem(TEST_KEYS.hub)
    expect(resolveHubUrl(readHubSources(TEST_KEYS.hub))).toBe('http://runtime.test:2')
    delete window.__RUNTIME_CONFIG__
    window.history.replaceState(null, '', '/')
  })
})

describe('preset hubs', () => {
  it('parses Name=hubUrl|trustedListUrl entries', () => {
    expect(parseHubs('Stock hub=http://a.test:8700/|https://x.test/t.txt, Verified = http://b.test:8701 ')).toEqual([
      { name: 'Stock hub', url: 'http://a.test:8700', trustedListUrl: 'https://x.test/t.txt' },
      { name: 'Verified', url: 'http://b.test:8701' },
    ])
  })

  it('drops malformed entries, duplicates and list URLs that are not http(s)', () => {
    expect(parseHubs('')).toEqual([])
    expect(parseHubs(undefined)).toEqual([])
    expect(parseHubs('nohub,=http://a.test,X=nope,A=http://a.test|javascript:1,B=http://a.test/')).toEqual([
      { name: 'A', url: 'http://a.test' },
    ])
  })

  it('uses runtime presets instead of build presets, never both', () => {
    expect(resolveHubs({ runtime: { HUBS: 'R=http://r.test' }, buildHubs: 'B=http://b.test' })).toEqual([
      { name: 'R', url: 'http://r.test' },
    ])
    expect(resolveHubs({ runtime: {}, buildHubs: 'B=http://b.test' })).toEqual([{ name: 'B', url: 'http://b.test' }])
  })
})
