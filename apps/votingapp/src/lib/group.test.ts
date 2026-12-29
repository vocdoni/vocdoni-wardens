import { describe, expect, it } from 'vitest'
import { linkShard, loadGroupContext, saveGroupContext, shardHub } from './group'

const memory = (): Storage => {
  const m = new Map<string, string>()
  return {
    getItem: (k) => m.get(k) ?? null,
    setItem: (k, v) => void m.set(k, v),
    removeItem: (k) => void m.delete(k),
    clear: () => m.clear(),
    key: () => null,
    get length() {
      return m.size
    },
  }
}

describe('group links', () => {
  it('follows only a shard URL this site uses', () => {
    expect(shardHub(['https://a.example', 'https://b.example/'], ['https://b.example'])).toBe('https://b.example')
    expect(shardHub(['https://a.example'], ['https://b.example'])).toBeNull()
    expect(shardHub(['not a url'], ['https://b.example'])).toBeNull()
  })

  it('takes the shard from the hash rule, or from the link under the district rule', () => {
    const shards = [{}, {}] as never
    expect(linkShard({ rule: 'hash', shards }, 1, '?shard=0')).toBe(1)
    expect(linkShard({ rule: 'district', shards }, null, '?shard=1')).toBe(1)
    expect(linkShard({ rule: 'district', shards }, null, '?shard=2')).toBeNull()
    expect(linkShard({ rule: 'district', shards }, null, '?shard=-1')).toBeNull()
    expect(linkShard({ rule: 'district', shards }, null, '')).toBeNull()
  })

  it('shows a group label only for the group the description claims', () => {
    const s = memory()
    const ctx = { groupId: 'a'.repeat(64), manifestDigest: 'b'.repeat(64), shard: 1, shards: 4, hub: 'https://h.example' }
    saveGroupContext(s, 'e1', ctx)
    expect(loadGroupContext(s, 'e1', 'a'.repeat(64))).toEqual(ctx)
    expect(loadGroupContext(s, 'e1', 'c'.repeat(64))).toBeNull()
    expect(loadGroupContext(s, 'e2', 'a'.repeat(64))).toBeNull()
  })
})
