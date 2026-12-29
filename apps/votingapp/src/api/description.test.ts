import { HubNetworkError, VerificationError, type MetadataDocument } from '@vocdoni/wardens-sdk'
import { describe, expect, it, vi } from 'vitest'
import { loadDescription } from './description'

const ID = 'ab'.repeat(32)
const doc = { bytes: new Uint8Array([1]), metadata: { title: 'Assembly' }, layout: {} } as unknown as MetadataDocument

describe('loadDescription', () => {
  it('returns a checked document', async () => {
    expect(await loadDescription({ metadata: vi.fn().mockResolvedValue(doc) }, ID)).toEqual({ status: 'ok', doc })
  })

  it('treats an election without one as having none', async () => {
    expect(await loadDescription({ metadata: vi.fn().mockResolvedValue(null) }, ID)).toEqual({ status: 'none' })
  })

  it('never returns a label of a tampered document', async () => {
    // What `elections.metadata` throws when the stored bytes are not the ones the id is bound to.
    const tampered = vi.fn().mockRejectedValue(new VerificationError('metadata_mismatch', 'the document hash is not the nonce'))
    const result = await loadDescription({ metadata: tampered }, ID)
    expect(result).toEqual({ status: 'mismatch' })
    expect(JSON.stringify(result)).not.toMatch(/Assembly|title/)
  })

  it('lets other failures through, so the page can offer a retry', async () => {
    await expect(loadDescription({ metadata: vi.fn().mockRejectedValue(new HubNetworkError('/metadata', false)) }, ID)).rejects.toThrow()
    await expect(loadDescription({ metadata: vi.fn().mockRejectedValue(new VerificationError('params_mismatch', 'x')) }, ID)).rejects.toThrow()
  })
})
