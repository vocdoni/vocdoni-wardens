import { TrustAnchorError } from '@vocdoni/wardens-sdk'
// The SDK's vendored SHA-256, which it does not export: the fingerprint the real WASM would report.
import { sha256Hex } from '../../../wardens-sdk-js/src/runtime/sha256'
import { describe, expect, it } from 'vitest'
import {
  effectiveSelection,
  loadTrust,
  resolveTrust,
  saveTrust,
  selectList,
  withSelection,
  withUserList,
  withoutUserList,
  type TrustState,
} from './trustStore'
import { TEST_KEYS } from '../test/app'

const HUB_A = 'http://a.test:8700'
const HUB_B = 'http://b.test:8701'
const LIST_A = `${'aa'.repeat(32)} warden-a1\n${'ab'.repeat(32)} warden-a2\n`
const LIST_B = `${'bb'.repeat(32)} warden-b1\n`
const PRESET_A = { name: 'A', url: HUB_A, trustedListUrl: 'http://a.test/trusted.txt' }
const CONFIG_OK = { status: 'ready' as const, text: LIST_B, url: PRESET_A.trustedListUrl }
// What the WASM reports for a list: its wardens and the SHA-256 of the exact text.
const described = (text: string, count: number) => ({
  status: 'ready' as const,
  text,
  count,
  sha256: sha256Hex(text),
})

describe('per-hub trusted lists', () => {
  it('stores a list for one hub only, with its provenance; the SHA-256 shown is the WASM one', () => {
    const state = withUserList({}, HUB_A, LIST_A, 'upload', 'trusted.txt', new Date('2026-12-16T12:00:00Z'))
    expect(state[HUB_A]).toEqual({
      selection: 'user',
      user: {
        text: LIST_A,
        wardens: 2,
        origin: 'upload',
        fileName: 'trusted.txt',
        savedAt: '2026-12-16T12:00:00.000Z',
      },
    })
    expect(state[HUB_B]).toBeUndefined()
    const selected = selectList(state[HUB_A], undefined, undefined, 'explorer')
    const provenance = 'uploaded by you (trusted.txt)'
    expect(selected).toEqual({ status: 'ready', source: 'user', text: LIST_A, provenance })
    expect(resolveTrust(selected, described(LIST_A, 2))).toEqual({
      status: 'ready',
      source: 'user',
      text: LIST_A,
      sha256: sha256Hex(LIST_A),
      wardens: 2,
      provenance,
    })
  })

  it('shows a fingerprint only for the exact text the run will use', () => {
    const selected = selectList(withUserList({}, HUB_A, LIST_A, 'paste')[HUB_A], undefined, undefined, 'explorer')
    expect(resolveTrust(selected, { status: 'loading' })).toEqual({ status: 'loading', source: 'user' })
    // A fingerprint of the previous list is not this list's.
    expect(resolveTrust(selected, described(LIST_B, 1))).toEqual({ status: 'loading', source: 'user' })
    expect(resolveTrust(selected, { status: 'error', message: 'line 3: bad key' })).toEqual({
      status: 'error',
      source: 'user',
      message: 'Your trusted list could not be read: line 3: bad key',
    })
    expect(resolveTrust({ status: 'none' }, described(LIST_A, 2))).toEqual({ status: 'none' })
  })

  it('never carries a list over to another hub', () => {
    let state: TrustState = withUserList({}, HUB_A, LIST_A, 'paste')
    expect(selectList(state[HUB_B], undefined, undefined, 'explorer')).toEqual({ status: 'none' })
    state = withUserList(state, HUB_B, LIST_B, 'paste')
    expect(selectList(state[HUB_A], undefined, undefined, 'explorer')).toMatchObject({ text: LIST_A })
    expect(selectList(state[HUB_B], undefined, undefined, 'explorer')).toMatchObject({ text: LIST_B })
    state = withoutUserList(state, HUB_B)
    expect(selectList(state[HUB_A], undefined, undefined, 'explorer')).toMatchObject({ status: 'ready' })
  })

  it('round-trips through storage and survives corrupt storage', () => {
    const state = withUserList({}, HUB_A, LIST_A, 'paste')
    saveTrust(window.localStorage, TEST_KEYS.trust, state)
    expect(loadTrust(window.localStorage, TEST_KEYS.trust)).toEqual(JSON.parse(JSON.stringify(state)))
    window.localStorage.setItem(TEST_KEYS.trust, '{not json')
    expect(loadTrust(window.localStorage, TEST_KEYS.trust)).toEqual({})
    window.localStorage.setItem(TEST_KEYS.trust, '[1]')
    expect(loadTrust(window.localStorage, TEST_KEYS.trust)).toEqual({})
  })

  it('rejects a malformed list and keeps the previous one', () => {
    const state = withUserList({}, HUB_A, LIST_A, 'paste')
    expect(() => withUserList(state, HUB_A, 'zz not a list', 'paste')).toThrow(TrustAnchorError)
    expect(() => withUserList(state, HUB_A, '', 'paste')).toThrow(TrustAnchorError)
    expect(state[HUB_A].user?.text).toBe(LIST_A)
  })
})

describe('no trust fallback', () => {
  it('defaults to the reader list, then the operator list, then none', () => {
    expect(effectiveSelection({ user: withUserList({}, HUB_A, LIST_A, 'paste')[HUB_A].user }, PRESET_A)).toBe('user')
    expect(effectiveSelection(undefined, PRESET_A)).toBe('config')
    expect(effectiveSelection(undefined, { name: 'B', url: HUB_B })).toBe('none')
    expect(effectiveSelection(undefined, undefined)).toBe('none')
  })

  it('removing the reader list selects none, not the operator list', () => {
    const state = withoutUserList(withUserList({}, HUB_A, LIST_A, 'paste'), HUB_A)
    expect(state[HUB_A]).toEqual({ selection: 'none' })
    expect(selectList(state[HUB_A], PRESET_A, CONFIG_OK, 'explorer')).toEqual({ status: 'none' })
  })

  it('a selected reader list that is missing or corrupt is an error, with the operator list available', () => {
    expect(selectList({ selection: 'user' }, PRESET_A, CONFIG_OK, 'explorer')).toMatchObject({
      status: 'error',
      source: 'user',
    })
    const corrupt = { selection: 'user' as const, user: { ...withUserList({}, HUB_A, LIST_A, 'paste')[HUB_A].user!, text: 'garbage' } }
    expect(selectList(corrupt, PRESET_A, CONFIG_OK, 'explorer')).toMatchObject({ status: 'error', source: 'user' })
  })

  it('a selected operator list that fails to load or parse is an error, with a reader list available', () => {
    const state = withSelection(withUserList({}, HUB_A, LIST_A, 'paste'), HUB_A, 'config')
    expect(selectList(state[HUB_A], PRESET_A, { status: 'error', message: 'HTTP 404' }, 'explorer')).toMatchObject({
      status: 'error',
      source: 'config',
      message: expect.stringContaining('HTTP 404'),
    })
    const html = { ...CONFIG_OK, text: '<html>not a list</html>' }
    expect(selectList(state[HUB_A], PRESET_A, html, 'explorer')).toMatchObject({
      status: 'error',
      source: 'config',
    })
    expect(selectList(state[HUB_A], PRESET_A, { status: 'loading' }, 'explorer')).toEqual({
      status: 'loading',
      source: 'config',
    })
    expect(selectList(state[HUB_A], { name: 'A', url: HUB_A }, undefined, 'explorer')).toMatchObject({
      status: 'error',
      source: 'config',
    })
  })

  it('labels the operator list as such', () => {
    const selected = selectList(undefined, PRESET_A, CONFIG_OK, 'explorer')
    expect(resolveTrust(selected, described(LIST_B, 1))).toMatchObject({
      status: 'ready',
      source: 'config',
      sha256: sha256Hex(LIST_B),
      wardens: 1,
      provenance: "supplied by this explorer's operator (http://a.test/trusted.txt)",
    })
    expect(selectList(undefined, PRESET_A, CONFIG_OK, 'app')).toMatchObject({
      provenance: "supplied by this app's operator (http://a.test/trusted.txt)",
    })
  })
})
