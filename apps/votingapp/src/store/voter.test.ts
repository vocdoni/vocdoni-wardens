import { describe, expect, it } from 'vitest'
import { forgetChoices, loadLastVote, loadOpenKey, saveLastVote, saveOpenKey, seedFromFragment, VOTER_STORAGE_KEY } from './voter'

const memory = () => {
  const data = new Map<string, string>()
  return { getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v) }
}

const HUB = 'http://localhost:8700'

describe('voter storage', () => {
  it('keeps one open-mode key per election and hub, so a revote reuses it', () => {
    const storage = memory()
    const key = { seed: 'aa', publicKey: 'pk', voterId: 'v1', credential: 'cc' }
    saveOpenKey(storage, HUB, 'e1', key)
    expect(loadOpenKey(storage, HUB, 'e1')).toEqual(key)
    expect(loadOpenKey(storage, HUB, 'e2')).toBeUndefined()
    expect(loadOpenKey(storage, 'http://other:8700', 'e1')).toBeUndefined()
  })

  it('keeps the last code per voter: two people may use one browser', () => {
    const storage = memory()
    saveLastVote(storage, HUB, 'e1', 'v1', { code: 'CODE1', at: 1 })
    saveLastVote(storage, HUB, 'e1', 'v2', { code: 'CODE2', at: 2 })
    saveLastVote(storage, HUB, 'e1', 'v1', { code: 'CODE3', at: 3 })
    expect(loadLastVote(storage, HUB, 'e1', 'v1')).toEqual({ code: 'CODE3', at: 3 })
    expect(loadLastVote(storage, HUB, 'e1', 'v2')).toEqual({ code: 'CODE2', at: 2 })
    expect(loadLastVote(storage, HUB, 'e1', 'v3')).toBeUndefined()
  })

  it('remembers the choices of the last ballot on the device, and drops ones it cannot read', () => {
    const storage = memory()
    saveLastVote(storage, HUB, 'e1', 'v1', { code: 'C1', at: 1, answer: [2, 0, 1], replaced: true })
    expect(loadLastVote(storage, HUB, 'e1', 'v1')).toEqual({ code: 'C1', at: 1, answer: [2, 0, 1], replaced: true })
    expect(loadLastVote(storage, HUB, 'e2', 'v1')).toBeUndefined()
    saveLastVote(storage, HUB, 'e1', 'v2', { code: 'C2', at: 2, answer: ['x', 3] as never })
    expect(loadLastVote(storage, HUB, 'e1', 'v2')).toEqual({ code: 'C2', at: 2 })
    // Choices kept per question by an earlier version are not a ballot's one answer.
    saveLastVote(storage, HUB, 'e1', 'v3', { code: 'C3', at: 3, answer: [[1], [2, 0]] as never })
    expect(loadLastVote(storage, HUB, 'e1', 'v3')).toEqual({ code: 'C3', at: 3 })
  })

  it('forgets the choices of one voter and keeps the code', () => {
    const storage = memory()
    saveLastVote(storage, HUB, 'e1', 'v1', { code: 'C1', at: 1, answer: [1, 3], replaced: true })
    saveLastVote(storage, HUB, 'e1', 'v2', { code: 'C2', at: 2, answer: [0] })
    expect(forgetChoices(storage, HUB, 'e1', 'v1')).toEqual({ code: 'C1', at: 1, replaced: true })
    expect(loadLastVote(storage, HUB, 'e1', 'v1')).toEqual({ code: 'C1', at: 1, replaced: true })
    expect(storage.getItem(VOTER_STORAGE_KEY)).not.toContain('[1,3]')
    expect(loadLastVote(storage, HUB, 'e1', 'v2')?.answer).toEqual([0])
    expect(forgetChoices(storage, HUB, 'e1', 'v3')).toBeUndefined()
  })

  it('reads damaged state as empty', () => {
    const storage = memory()
    storage.setItem(VOTER_STORAGE_KEY, '[1,2]')
    expect(loadOpenKey(storage, HUB, 'e1')).toBeUndefined()
    saveLastVote(storage, HUB, 'e1', 'v1', { code: 'C', at: 1 })
    expect(loadLastVote(storage, HUB, 'e1', 'v1')?.code).toBe('C')
    expect(loadLastVote(undefined, HUB, 'e1', 'v1')).toBeUndefined()
  })
})

describe('seedFromFragment', () => {
  it('takes exactly a 32-byte hex key', () => {
    const seed = 'ab'.repeat(32)
    expect(seedFromFragment(`#${seed}`)).toBe(seed)
    expect(seedFromFragment(`#${seed.toUpperCase()}`)).toBe(seed)
    expect(seedFromFragment('')).toBeUndefined()
    expect(seedFromFragment('#abc')).toBeUndefined()
    expect(seedFromFragment(`#${seed}00`)).toBeUndefined()
    expect(seedFromFragment(`#${'zz'.repeat(32)}`)).toBeUndefined()
  })
})
