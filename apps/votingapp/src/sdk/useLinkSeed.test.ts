import { act, renderHook } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import { useLinkSeed } from './useLinkSeed'

const E1 = '11'.repeat(32)
const E2 = '22'.repeat(32)
const A = 'aa'.repeat(32)
const B = 'bb'.repeat(32)

const open = (electionId: string, fragment: string) => window.history.replaceState(null, '', `/vote/${electionId}${fragment}`)
/** Typing a link in the address bar of the same page: a new fragment and a `hashchange`. */
const openInTab = (fragment: string) =>
  act(() => {
    window.history.pushState(null, '', `${window.location.pathname}${fragment}`)
    window.dispatchEvent(new Event('hashchange'))
  })

describe('useLinkSeed', () => {
  beforeEach(() => {
    window.sessionStorage.clear()
    open(E1, '')
  })

  it('reads the key, drops it from the address and keeps it for a reload', () => {
    open(E1, `#${A}`)
    const first = renderHook(() => useLinkSeed(E1, `#${A}`))
    expect(first.result.current).toEqual({ electionId: E1, seed: A, malformed: false })
    expect(window.location.hash).toBe('')
    first.unmount()
    expect(renderHook(() => useLinkSeed(E1, '')).result.current.seed).toBe(A)
  })

  it('a second fragment replaces the first and is dropped from the address', () => {
    open(E1, `#${A}`)
    const { result } = renderHook(() => useLinkSeed(E1, `#${A}`))
    openInTab(`#${B}`)
    expect(result.current.seed).toBe(B)
    expect(window.location.href).not.toContain('#')
    // The first voter's link again: the router's fragment is the same as at the start.
    openInTab(`#${A}`)
    expect(result.current.seed).toBe(A)
    expect(window.location.href).not.toContain('#')
    expect(window.sessionStorage.getItem(`wardens-votingapp.link.${E1}`)).toBe(A)
  })

  it('a fragment that is no key ends the earlier voter’s session', () => {
    open(E1, `#${A}`)
    const { result, unmount } = renderHook(() => useLinkSeed(E1, `#${A}`))
    openInTab('#abc')
    expect(result.current).toEqual({ electionId: E1, seed: undefined, malformed: true })
    unmount()
    expect(renderHook(() => useLinkSeed(E1, '')).result.current.seed).toBeUndefined()
  })

  it('does not carry a key to another vote in the same tab', () => {
    open(E1, `#${A}`)
    const { result, rerender } = renderHook(({ id, hash }) => useLinkSeed(id, hash), { initialProps: { id: E1, hash: `#${A}` } })
    open(E2, '')
    rerender({ id: E2, hash: '' })
    expect(result.current).toEqual({ electionId: E2, malformed: false })
    open(E2, `#${B}`)
    rerender({ id: E2, hash: `#${B}` })
    expect(result.current.seed).toBe(B)
    expect(window.location.hash).toBe('')
    open(E1, '')
    rerender({ id: E1, hash: '' })
    expect(result.current.seed).toBe(A)
  })
})
