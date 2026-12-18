import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { atLeast, openVoterKey, ROBOT_STEP_MS } from './vote'

vi.mock('@vocdoni/wardens-sdk', () => ({
  GateClient: class {
    challenge = () => Promise.resolve({})
    requestCredential = () => Promise.resolve(new Uint8Array([1, 2]))
  },
  solveChallenge: () => Promise.resolve({}),
  bytesToHex: () => '0102',
}))
vi.mock('~sdk/signers', () => ({
  newDemoKey: () => Promise.resolve({ seed: 'aa', publicKey: 'pk' }),
  voterIdOf: () => Promise.resolve('voter'),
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
