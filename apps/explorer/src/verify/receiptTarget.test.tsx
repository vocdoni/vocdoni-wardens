import { act, renderHook, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { ReceiptError } from '@vocdoni/wardens-sdk'
import { IDLE, type RunKey } from '~verify/run'
import { fragmentOf, NOT_A_CODE, parseReceiptFragment, useReceiptTarget, type Target } from '~verify/receiptTarget'
import { useVerification } from '~verify/useVerification'
import type { VerificationReport } from '~types/api'

const ELECTION = 'e1'.repeat(32)
const code = (c: string) => c.repeat(130)
const digestOf = (text: string) => text.charCodeAt(0).toString(16).padStart(2, '0').repeat(32)

/** Stands in for the WASM decoder: a code names the ballot its first character gives. */
const read = async (input: string): Promise<Target> => {
  const text = input.trim().replace(/^#/, '')
  if (/^[A-Za-z0-9_-]{130}$/.test(text)) return { electionId: ELECTION, pkgDigest: digestOf(text), code: text }
  const ids = parseReceiptFragment(text)
  if (ids) return ids
  throw new ReceiptError('this is not a verification code')
}

const keyOf = (t: Target | undefined): RunKey[] =>
  t
    ? [{ hubUrl: 'http://a.test:8700', electionId: t.electionId, trustSource: 'user', trustListSha256: 'aa', checkBallotProofs: false, kind: 'full', receipt: t.code ?? t.pkgDigest }]
    : []

/** The verify page's state: the ballot in hand and the check that answers for it. */
const usePage = ({ hash, write }: { hash: string; write: (fragment: string) => void }) => {
  const receipt = useReceiptTarget(hash, write, read)
  const keys = keyOf(receipt.target)
  return { ...receipt, keys, run: useVerification(keys) }
}

const mount = (hash = '') => {
  const write = vi.fn()
  const view = renderHook(usePage, { initialProps: { hash, write } })
  return { ...view, write, go: (next: string) => view.rerender({ hash: next, write }) }
}

describe('the code on the verify page', () => {
  it('a new code after the "#" replaces the old one, its answer and its check', async () => {
    const { result, go } = mount(`#${code('A')}`)
    await waitFor(() => expect(result.current.target?.code).toBe(code('A')))
    expect(result.current.draft).toBe(code('A'))
    const key = result.current.keys[0]
    act(() => result.current.run.start(key, async () => ({ verdict: 'verified' }) as VerificationReport))
    await waitFor(() => expect(result.current.run.state.status).toBe('done'))

    go(`#${code('B')}`)
    await waitFor(() => expect(result.current.target?.code).toBe(code('B')))
    expect(result.current.target?.pkgDigest).toBe(digestOf('B'))
    expect(result.current.draft).toBe(code('B'))
    expect(result.current.edited).toBe(false)
    expect(result.current.run.state).toBe(IDLE)
  })

  it('a new code typed in the box replaces the old one and drops its check', async () => {
    const { result, write } = mount(`#${code('A')}`)
    await waitFor(() => expect(result.current.target?.code).toBe(code('A')))
    act(() => result.current.run.start(result.current.keys[0], async () => ({ verdict: 'verified' }) as VerificationReport))
    await waitFor(() => expect(result.current.run.state.status).toBe('done'))

    act(() => result.current.setDraft(code('B')))
    expect(result.current.edited).toBe(true)
    await act(() => result.current.check(result.current.draft))
    expect(result.current.target?.code).toBe(code('B'))
    expect(write).toHaveBeenLastCalledWith(code('B'))
    expect(result.current.run.state).toBe(IDLE)
  })

  it('keeps a pasted code in the box as it was pasted', async () => {
    const { result, write, go } = mount()
    const pasted = `  ${code('A')}\n`
    act(() => result.current.setDraft(pasted))
    await act(() => result.current.check(pasted))
    expect(write).toHaveBeenCalledWith(code('A'))
    // The address the page wrote itself comes back as a hash change: it is not followed.
    go(`#${code('A')}`)
    await waitFor(() => expect(result.current.target?.code).toBe(code('A')))
    expect(result.current.draft).toBe(pasted)
    expect(result.current.draft).not.toContain('/')
    expect(result.current.edited).toBe(false)
  })

  it('going back to an earlier code follows it again', async () => {
    const { result, go } = mount(`#${code('A')}`)
    await waitFor(() => expect(result.current.target?.code).toBe(code('A')))
    go(`#${code('B')}`)
    await waitFor(() => expect(result.current.target?.code).toBe(code('B')))
    go(`#${code('A')}`)
    await waitFor(() => expect(result.current.target?.code).toBe(code('A')))
    expect(result.current.draft).toBe(code('A'))
  })

  it('something that is not a code leaves no ballot on the page', async () => {
    const { result, go } = mount(`#${code('A')}`)
    await waitFor(() => expect(result.current.target).toBeDefined())
    go('#not-a-code')
    await waitFor(() => expect(result.current.error).toBe(NOT_A_CODE))
    expect(result.current.target).toBeUndefined()
    expect(result.current.keys).toEqual([])
  })

  it('an old link names the ballot by its two ids', async () => {
    const { result } = mount(`#${ELECTION}/${digestOf('A')}`)
    await waitFor(() => expect(result.current.target).toEqual({ electionId: ELECTION, pkgDigest: digestOf('A') }))
    expect(fragmentOf(result.current.target as Target)).toBe(`${ELECTION}/${digestOf('A')}`)
  })
})
