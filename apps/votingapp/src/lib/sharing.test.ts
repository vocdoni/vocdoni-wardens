import { describe, expect, it, vi } from 'vitest'
import type { StoredElection } from '~store/elections'
import { retryDescription, shareState } from './sharing'

const election = (change: Partial<StoredElection> = {}): StoredElection => ({
  hubUrl: 'http://localhost:8700',
  electionId: 'ab'.repeat(32),
  paramsHex: '00',
  title: 'Assembly',
  access: 'open',
  createdAt: '2026-12-18T10:00:00.000Z',
  end: '2026-12-19T10:00:00.000Z',
  organizer: { seed: '11'.repeat(32), publicKey: '22' },
  voters: [],
  ...change,
})

describe('shareState', () => {
  it('waits for the description before anything is shared', () => {
    expect(shareState(election({ pendingMetadata: '7b7d' }), 'ready')).toBe('description')
    expect(shareState(election({ pendingMetadata: '7b7d' }), 'key_ceremony')).toBe('description')
  })

  it('follows the election once the description is stored', () => {
    expect(shareState(election(), undefined)).toBe('preparing')
    expect(shareState(election(), 'key_ceremony')).toBe('preparing')
    expect(shareState(election(), 'ready')).toBe('open')
    for (const state of ['closing', 'tallying', 'finished', 'failed'] as const) expect(shareState(election(), state)).toBe('closed')
  })
})

describe('retryDescription', () => {
  it('uploads the kept bytes and forgets them once the hub has them', async () => {
    const upload = vi.fn().mockResolvedValue(true)
    const result = await retryDescription(election({ pendingMetadata: '7b7d' }), upload)
    expect(upload).toHaveBeenCalledWith('ab'.repeat(32), new Uint8Array([0x7b, 0x7d]))
    expect(result.stored).toBe(true)
    expect(result.election).not.toHaveProperty('pendingMetadata')
    expect(shareState(result.election, 'ready')).toBe('open')
  })

  it('keeps the bytes when the hub does not take them, so the retry can be repeated', async () => {
    const pending = election({ pendingMetadata: '7b7d' })
    const refused = await retryDescription(pending, vi.fn().mockResolvedValue(false))
    expect(refused).toEqual({ election: pending, stored: false })
    expect(shareState(refused.election, 'ready')).toBe('description')
    await expect(retryDescription(pending, vi.fn().mockRejectedValue(new Error('offline')))).rejects.toThrow('offline')
    expect(pending.pendingMetadata).toBe('7b7d')
  })

  it('does nothing for an election whose description is stored', async () => {
    const upload = vi.fn()
    expect(await retryDescription(election(), upload)).toEqual({ election: election(), stored: true })
    expect(upload).not.toHaveBeenCalled()
  })
})
