import { TrustListError, sha256Hex } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import {
  TRUST_STORAGE_KEY,
  effectiveSelection,
  loadTrust,
  resolveTrust,
  saveTrust,
  withSelection,
  withUserList,
  withoutUserList,
  type TrustState,
} from '~config/trustStore'

const HUB_A = 'http://a.test:8700'
const HUB_B = 'http://b.test:8701'
const LIST_A = `${'aa'.repeat(32)} warden-a1\n${'ab'.repeat(32)} warden-a2\n`
const LIST_B = `${'bb'.repeat(32)} warden-b1\n`
const PRESET_A = { name: 'A', url: HUB_A, trustedListUrl: 'http://a.test/trusted.txt' }
const CONFIG_OK = { status: 'ready' as const, text: LIST_B, url: PRESET_A.trustedListUrl }

describe('per-hub trusted lists', () => {
  it('stores a list for one hub only, with its SHA-256 and provenance', () => {
    const state = withUserList({}, HUB_A, LIST_A, 'upload', 'trusted.txt', new Date('2026-12-16T12:00:00Z'))
    expect(state[HUB_A]).toEqual({
      selection: 'user',
      user: { text: LIST_A, sha256: sha256Hex(LIST_A), wardens: 2, origin: 'upload', fileName: 'trusted.txt', savedAt: '2026-12-16T12:00:00.000Z' },
    })
    expect(state[HUB_B]).toBeUndefined()
    expect(resolveTrust(state[HUB_A], undefined, undefined)).toMatchObject({
      status: 'ready',
      source: 'user',
      sha256: sha256Hex(LIST_A),
      wardens: 2,
      provenance: 'uploaded by you (trusted.txt)',
    })
  })

  it('never carries a list over to another hub', () => {
    let state: TrustState = withUserList({}, HUB_A, LIST_A, 'paste')
    expect(resolveTrust(state[HUB_B], undefined, undefined)).toEqual({ status: 'none' })
    state = withUserList(state, HUB_B, LIST_B, 'paste')
    expect(resolveTrust(state[HUB_A], undefined, undefined)).toMatchObject({ sha256: sha256Hex(LIST_A) })
    expect(resolveTrust(state[HUB_B], undefined, undefined)).toMatchObject({ sha256: sha256Hex(LIST_B) })
    state = withoutUserList(state, HUB_B)
    expect(resolveTrust(state[HUB_A], undefined, undefined)).toMatchObject({ status: 'ready' })
  })

  it('round-trips through storage and survives corrupt storage', () => {
    const state = withUserList({}, HUB_A, LIST_A, 'paste')
    saveTrust(window.localStorage, state)
    expect(loadTrust(window.localStorage)).toEqual(JSON.parse(JSON.stringify(state)))
    window.localStorage.setItem(TRUST_STORAGE_KEY, '{not json')
    expect(loadTrust(window.localStorage)).toEqual({})
    window.localStorage.setItem(TRUST_STORAGE_KEY, '[1]')
    expect(loadTrust(window.localStorage)).toEqual({})
  })

  it('rejects a malformed list and keeps the previous one', () => {
    const state = withUserList({}, HUB_A, LIST_A, 'paste')
    expect(() => withUserList(state, HUB_A, 'zz not a list', 'paste')).toThrow(TrustListError)
    expect(() => withUserList(state, HUB_A, '', 'paste')).toThrow(TrustListError)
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
    expect(resolveTrust(state[HUB_A], PRESET_A, CONFIG_OK)).toEqual({ status: 'none' })
  })

  it('a selected reader list that is missing or corrupt is an error, with the operator list available', () => {
    expect(resolveTrust({ selection: 'user' }, PRESET_A, CONFIG_OK)).toMatchObject({ status: 'error', source: 'user' })
    const corrupt = { selection: 'user' as const, user: { ...withUserList({}, HUB_A, LIST_A, 'paste')[HUB_A].user!, text: 'garbage' } }
    expect(resolveTrust(corrupt, PRESET_A, CONFIG_OK)).toMatchObject({ status: 'error', source: 'user' })
  })

  it('a selected operator list that fails to load or parse is an error, with a reader list available', () => {
    const state = withSelection(withUserList({}, HUB_A, LIST_A, 'paste'), HUB_A, 'config')
    expect(resolveTrust(state[HUB_A], PRESET_A, { status: 'error', message: 'HTTP 404' })).toMatchObject({
      status: 'error',
      source: 'config',
      message: expect.stringContaining('HTTP 404'),
    })
    expect(resolveTrust(state[HUB_A], PRESET_A, { ...CONFIG_OK, text: '<html>not a list</html>' })).toMatchObject({
      status: 'error',
      source: 'config',
    })
    expect(resolveTrust(state[HUB_A], PRESET_A, { status: 'loading' })).toEqual({ status: 'loading', source: 'config' })
    expect(resolveTrust(state[HUB_A], { name: 'A', url: HUB_A }, undefined)).toMatchObject({ status: 'error', source: 'config' })
  })

  it('labels the operator list as such', () => {
    expect(resolveTrust(undefined, PRESET_A, CONFIG_OK)).toMatchObject({
      status: 'ready',
      source: 'config',
      sha256: sha256Hex(LIST_B),
      provenance: "supplied by this explorer's operator (http://a.test/trusted.txt)",
    })
  })
})
