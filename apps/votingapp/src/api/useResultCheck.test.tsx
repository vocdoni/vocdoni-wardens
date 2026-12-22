import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { act, renderHook, waitFor } from '@testing-library/react'
import type { Report, VerificationPlan } from '@vocdoni/wardens-sdk'
import type { ReactNode } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useResultCheck, type ResultCheck } from './useResultCheck'

const ID = 'ab'.repeat(32)
const mocks = vi.hoisted(() => ({ plan: vi.fn(), verify: vi.fn() }))

vi.mock('@vocdoni/wardens-sdk', async (original) => ({
  ...(await original<typeof import('@vocdoni/wardens-sdk')>()),
  planVerification: (...args: unknown[]) => mocks.plan(...args) as Promise<VerificationPlan>,
}))
vi.mock('@vocdoni/wardens-ui', async (original) => ({
  ...(await original<typeof import('@vocdoni/wardens-ui')>()),
  useHub: () => ({
    hubUrl: 'http://localhost:8700',
    sdk: { api: {}, init: async () => undefined, verifyElection: mocks.verify },
    trust: { resolved: { status: 'ready', sha256: 'ff' }, needFingerprint: () => undefined },
  }),
}))

const plan = (ballotCount: number, estimatedBytes: number | null): VerificationPlan => ({
  electionId: ID,
  batchCount: 1,
  ballotCount,
  checkBallotProofs: false,
  maxBallots: 100_000,
  allowed: true,
  estimatedBytes,
  cliCommand: 'wardens-cli',
})

const report = (checkBallotProofs: boolean, over: Partial<Report> = {}): Report => ({
  verdict: 'verified',
  hubUrl: 'http://localhost:8700',
  electionId: ID,
  paramsDigest: 'cd'.repeat(32),
  manifestHead: null,
  state: 'finished',
  tally: ['1', '2'],
  consistency: 'consistent',
  excludedCount: 0,
  partials: 2,
  countedCount: 3,
  checkKind: checkBallotProofs ? 'fullWithProofs' : 'full',
  ballotProofsChecked: checkBallotProofs,
  bodiesBoundByFreeze: true,
  warnings: checkBallotProofs ? [] : ['ballot proofs not checked'],
  receipt: null,
  trustSource: 'config',
  trustListSha256: 'ff',
  bytesReceived: 10,
  error: null,
  errorCode: null,
  ...over,
})

const NO_POLICY = {
  verdict: 'incomplete',
  state: null,
  tally: null,
  countedCount: null,
  error: 'ballot proofs not checked: the hub serves no ballot policy for this election',
  errorCode: 'no_ballot_policy',
} as const

const proofsAsked = () => mocks.verify.mock.calls.map((c) => (c[1] as { checkBallotProofs: boolean }).checkBallotProofs)

const run = () => {
  const client = new QueryClient()
  const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={client}>{children}</QueryClientProvider>
  return renderHook(() => useResultCheck(ID, ['1', '2']), { wrapper })
}

const done = async (hook: ReturnType<typeof run>) => {
  await waitFor(() => expect(hook.result.current?.status).toBe('done'))
  return hook.result.current as Extract<ResultCheck, { status: 'done' }>
}

describe('useResultCheck', () => {
  beforeEach(() => {
    mocks.plan.mockReset()
    mocks.verify.mockReset()
    mocks.verify.mockImplementation((_id: string, o: { checkBallotProofs: boolean }) => Promise.resolve(report(o.checkBallotProofs)))
  })

  it('checks the ballot proofs by itself when their download fits the budget', async () => {
    mocks.plan.mockResolvedValue(plan(11, 11_000))
    const check = await done(run())
    expect(proofsAsked()).toEqual([true])
    expect(check.outcome).toMatchObject({ kind: 'checked', proofs: true, counted: 3, paramsDigest: 'cd'.repeat(32) })
    expect(check.proofs).toBeUndefined()
  })

  it('counts by itself above the budget, and checks the proofs on a click, saying their size', async () => {
    mocks.plan.mockResolvedValue(plan(15, 15_000))
    const hook = run()
    const first = await done(hook)
    expect(proofsAsked()).toEqual([false])
    expect(first.outcome).toMatchObject({ kind: 'checked', proofs: false })
    expect(first.proofs?.size).toBe('about 5.1 MB')
    act(() => first.proofs?.run())
    await waitFor(() => expect(proofsAsked()).toEqual([false, true]))
    const second = await done(hook)
    expect(second.outcome).toMatchObject({ kind: 'checked', proofs: true })
    expect(second.proofs).toBeUndefined()
  })

  it('checks the count of a vote whose service serves no ballot policy, and offers no proofs', async () => {
    mocks.plan.mockResolvedValue(plan(3, 3_000))
    mocks.verify.mockImplementation((_id: string, o: { checkBallotProofs: boolean }) =>
      Promise.resolve(o.checkBallotProofs ? report(true, NO_POLICY) : report(false))
    )
    const check = await done(run())
    expect(proofsAsked()).toEqual([true, false])
    expect(check.outcome).toMatchObject({ kind: 'checked', proofs: false })
    expect(check.outcome.kind === 'checked' && check.outcome.warnings).toContain(NO_POLICY.error)
    expect(check.proofs).toBeUndefined()
  })
})
