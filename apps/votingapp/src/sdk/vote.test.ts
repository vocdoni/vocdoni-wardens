import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { atLeast, castAnswers, openVoterKey, ROBOT_STEP_MS, sealFailure, waitStored } from './vote'

vi.mock('@vocdoni/wardens-sdk', () => ({
  WasmError: class WasmError extends Error {
    constructor(
      readonly reason: string,
      message: string
    ) {
      super(message)
    }
  },
  encodeAnswers: () => Promise.resolve([0n, 1n]),
  encodeReceiptCode: () => Promise.resolve('CODE'),
  hexToBytes: () => new Uint8Array(),
  GateClient: class {
    challenge = () => Promise.resolve({})
    requestCredential = () => Promise.resolve(new Uint8Array([1, 2]))
  },
  solveChallenge: () => Promise.resolve({}),
  bytesToHex: () => '0102',
}))
const { waitForBallotStatus, castBallot } = vi.hoisted(() => ({ waitForBallotStatus: vi.fn(), castBallot: vi.fn() }))
vi.mock('~sdk/signers', () => ({
  newDemoKey: () => Promise.resolve({ seed: 'aa', publicKey: 'pk' }),
  voterIdOf: () => Promise.resolve('voter'),
  withSigningSdk: (_hub: string, _anchor: unknown, _seed: string, use: (sdk: unknown) => unknown) => use({ waitForBallotStatus, castBallot }),
}))

describe('the robot check step', () => {
  beforeEach(() => void vi.useFakeTimers())
  afterEach(() => void vi.useRealTimers())

  it('waits only for what is left of the time', async () => {
    const done = vi.fn()
    void atLeast(800, Date.now() - 300).then(done)
    await vi.advanceTimersByTimeAsync(499)
    expect(done).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(1)
    expect(done).toHaveBeenCalled()
  })

  it('stays on screen even when the check itself ends at once', async () => {
    const phases: string[] = []
    const key = openVoterKey({ gateUrl: 'http://gate.example.org', electionId: 'e1', stored: undefined, onPhase: (p) => phases.push(p) })
    await vi.advanceTimersByTimeAsync(ROBOT_STEP_MS - 1)
    expect(phases).toEqual(['robot'])
    await vi.advanceTimersByTimeAsync(1)
    expect(phases).toEqual(['robot', 'pass'])
    expect(await key).toEqual({ seed: 'aa', publicKey: 'pk', voterId: 'voter', credential: '0102' })
  })

  it('runs no robot check for a browser that holds its pass', async () => {
    const onPhase = vi.fn()
    const stored = { seed: 'aa', publicKey: 'pk', voterId: 'voter', credential: 'cc' }
    expect(await openVoterKey({ gateUrl: 'http://gate.example.org', electionId: 'e1', stored, onPhase })).toBe(stored)
    expect(onPhase).not.toHaveBeenCalled()
  })
})

describe('waiting for the wardens', () => {
  it("keeps the SDK's wait, which goes on while the queue moves, unless a timeout is given", async () => {
    waitForBallotStatus.mockResolvedValue({ status: 'logged' })
    const args = { hubUrl: 'http://hub', anchor: { text: '', source: 'config' as const }, electionId: 'e1', pkgDigest: 'dd', seed: 'aa' }
    expect(await waitStored(args)).toEqual({ state: 'stored' })
    expect(waitForBallotStatus).toHaveBeenLastCalledWith('e1', 'dd', {})
    await waitStored({ ...args, timeoutMs: 5_000 })
    expect(waitForBallotStatus).toHaveBeenLastCalledWith('e1', 'dd', { timeoutMs: 5_000 })
  })
})

describe('sealing a ballot', () => {
  const args = { hubUrl: 'http://hub', anchor: { text: '', source: 'config' as const }, electionId: 'e1', paramsHex: '00', doc: {} as never, answer: [1], seed: 'aa' }

  it('shows the SDK’s stages as reading the rules, proving and sending', async () => {
    castBallot.mockImplementation(async (_config: unknown, options: { onProgress: (p: { stage: string }) => void }) => {
      for (const stage of ['key-set', 'policy', 'weight', 'building', 'proving', 'signing', 'submitting']) options.onProgress({ stage })
      return { receipt: {}, pkgDigest: 'dd' }
    })
    const phases: string[] = []
    expect(await castAnswers({ ...args, onPhase: (p) => phases.push(p) })).toEqual({ code: 'CODE', pkgDigest: 'dd' })
    expect(phases.filter((p, i) => p !== phases[i - 1])).toEqual(['rules', 'proving', 'sending'])
    expect(castBallot.mock.calls[0][0]).toMatchObject({ electionId: 'e1', votes: [0n, 1n], expectedParamsHex: '00' })
  })

  it('tells a device that could not prove from code that did not load, also behind a cause', async () => {
    const { WasmError } = await import('@vocdoni/wardens-sdk')
    expect(sealFailure(new WasmError('trap', 'unreachable'))).toBe('device')
    expect(sealFailure(new WasmError('worker', 'the worker ended'))).toBe('device')
    expect(sealFailure(new WasmError('load', 'HTTP 503'))).toBe('load')
    expect(sealFailure(new WasmError('integrity', 'pin'))).toBe('load')
    expect(sealFailure(new Error('wrapped', { cause: new WasmError('trap', 'out of memory') }))).toBe('device')
    expect(sealFailure(new Error('refused'))).toBeUndefined()
    expect(sealFailure('text')).toBeUndefined()
  })
})
