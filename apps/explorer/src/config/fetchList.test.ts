import { describe, expect, it } from 'vitest'
import { MAX_LIST_BYTES, fetchConfigList } from '~config/fetchList'

const LIST = `${'ab'.repeat(32)} warden-1\n`
const serve = (body: BodyInit | null, init: ResponseInit = {}) => (() => Promise.resolve(new Response(body, init))) as typeof fetch

describe('the operator list', () => {
  it('reads a list as text', async () => {
    await expect(fetchConfigList('http://x/trusted.txt', serve(LIST))).resolves.toBe(LIST)
  })

  it('refuses a list over 1 MiB, declared or streamed', async () => {
    const declared = serve('', { headers: { 'content-length': String(MAX_LIST_BYTES + 1) } })
    await expect(fetchConfigList('http://x/l', declared)).rejects.toThrow('larger than 1 MiB')
    const streamed = serve(new Uint8Array(MAX_LIST_BYTES + 1))
    await expect(fetchConfigList('http://x/l', streamed)).rejects.toThrow('larger than 1 MiB')
    await expect(fetchConfigList('http://x/l', serve(new Uint8Array(MAX_LIST_BYTES)))).resolves.toHaveLength(MAX_LIST_BYTES)
  })

  it('reports an unreachable URL and an error status', async () => {
    const down = (() => Promise.reject(new TypeError('Failed to fetch'))) as typeof fetch
    await expect(fetchConfigList('http://x/l', down)).rejects.toThrow('unreachable')
    await expect(fetchConfigList('http://x/l', serve('no', { status: 404 }))).rejects.toThrow('HTTP 404')
  })
})
