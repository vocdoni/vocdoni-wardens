import { act, renderHook, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { VerificationReport } from '~types/api'
import { IDLE, sameRun, visibleRun, type RunKey, type RunState } from '~verify/run'
import { AUTO_CHECK_MAX_BYTES, autoCheckable } from '~verify/useElectionCheck'
import { useVerification } from '~verify/useVerification'

const KEY: RunKey = {
  hubUrl: 'http://a.test:8700',
  electionId: 'e1'.repeat(32),
  trustSource: 'user',
  trustListSha256: 'aa',
  checkBallotProofs: false,
  kind: 'full',
  receipt: null,
}

const report = (over: Partial<VerificationReport> = {}): VerificationReport => ({
  verdict: 'verified',
  hubUrl: KEY.hubUrl,
  electionId: KEY.electionId,
  paramsDigest: null,
  manifestHead: null,
  state: 'finished',
  tally: ['4', '3'],
  consistency: 'consistent',
  excludedCount: 0,
  partials: null,
  countedCount: 7,
  checkKind: 'full',
  ballotProofsChecked: false,
  bodiesBoundByFreeze: true,
  warnings: [],
  receipt: null,
  trustSource: 'user',
  trustListSha256: 'aa',
  bytesReceived: 1,
  error: null,
  errorCode: null,
  ...over,
})

const CHANGES: [string, Partial<RunKey>][] = [
  ['hub', { hubUrl: 'http://b.test:8701' }],
  ['election', { electionId: 'e2'.repeat(32) }],
  ['trust list', { trustListSha256: 'bb' }],
  ['trust source', { trustSource: 'config' }],
  ['trust source to hub', { trustSource: 'hub', trustListSha256: null }],
  ['proof option', { checkBallotProofs: true }],
  ['check kind', { kind: 'light' }],
  ['receipt', { receipt: 'ff' }],
]

describe('badge invalidation', () => {
  const done: RunState = { status: 'done', key: KEY, report: report() }

  it('shows a run only for the question it answered', () => {
    expect(visibleRun(done, [KEY])).toBe(done)
    expect(visibleRun(done, [{ ...KEY }])).toBe(done)
    expect(visibleRun(done, [])).toBe(IDLE)
  })

  it.each(CHANGES)('clears the badge when the %s changes', (_, change) => {
    const next = { ...KEY, ...change }
    expect(sameRun(KEY, next)).toBe(false)
    expect(visibleRun(done, [next])).toBe(IDLE)
    expect(visibleRun({ status: 'running', key: KEY, progress: null }, [next])).toBe(IDLE)
  })

  it.each(CHANGES)('the hook drops a finished run when the %s changes, and does not bring it back', async (_, change) => {
    const { result, rerender } = renderHook(({ key }) => useVerification([key]), { initialProps: { key: KEY } })
    act(() => result.current.start(KEY, () => Promise.resolve(report())))
    await waitFor(() => expect(result.current.state.status).toBe('done'))

    rerender({ key: { ...KEY, ...change } })
    expect(result.current.state).toBe(IDLE)
    // Going back to the first question does not resurrect the old verdict.
    rerender({ key: KEY })
    await waitFor(() => expect(result.current.state).toBe(IDLE))
  })

  it('cancels a running check when the question changes and ignores its late result', async () => {
    let signalSeen: AbortSignal | undefined
    let finish: (r: VerificationReport) => void = () => undefined
    const { result, rerender } = renderHook(({ key }) => useVerification([key]), { initialProps: { key: KEY } })
    act(() =>
      result.current.start(KEY, (signal) => {
        signalSeen = signal
        return new Promise((resolve) => (finish = resolve))
      })
    )
    expect(result.current.state.status).toBe('running')

    rerender({ key: { ...KEY, hubUrl: 'http://b.test:8701' } })
    await waitFor(() => expect(signalSeen?.aborted).toBe(true))
    await act(async () => {
      finish(report())
      await Promise.resolve()
    })
    expect(result.current.state).toBe(IDLE)
  })

  it('reports a run that could not start, and replaces a run with the next one', async () => {
    const { result } = renderHook(() => useVerification([KEY]))
    act(() => result.current.start(KEY, () => Promise.reject(new Error('over the limit'))))
    await waitFor(() => expect(result.current.state).toMatchObject({ status: 'error', message: 'over the limit' }))
    act(() => result.current.start(KEY, () => Promise.resolve(report({ verdict: 'refuted' }))))
    await waitFor(() => expect(result.current.state).toMatchObject({ status: 'done', report: { verdict: 'refuted' } }))
  })
})

describe('the automatic check', () => {
  it('starts only for a plan that is allowed, of known size and within the limit', () => {
    expect(autoCheckable({ allowed: true, estimatedBytes: 425_500 })).toBe(true)
    expect(autoCheckable({ allowed: true, estimatedBytes: AUTO_CHECK_MAX_BYTES })).toBe(true)
    expect(autoCheckable({ allowed: true, estimatedBytes: AUTO_CHECK_MAX_BYTES + 1 })).toBe(false)
    expect(autoCheckable({ allowed: true, estimatedBytes: null })).toBe(false)
    expect(autoCheckable({ allowed: false, estimatedBytes: 10 })).toBe(false)
    expect(autoCheckable(undefined)).toBe(false)
  })
})
