import type { Group } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { digestOrigin, servedSum, shardOfElection, shardRow, siteHub } from './present'

const id = (c: string) => c.repeat(64)
const group: Group = {
  groupId: id('a'),
  manifestDigest: id('b'),
  organizerPk: id('c'),
  groupNonce: id('d'),
  start: 1,
  end: 2,
  rule: 'hash',
  rollSize: 3000n,
  shards: [0, 1, 2].map((index) => ({
    index,
    electionId: id(String(index)),
    censusRoot: id('e'),
    size: 1000,
    paramsDigest: id('f'),
    urls: [`https://h${index}.example`],
  })),
  amendments: [],
  current: [
    { index: 0, electionId: id('0'), urls: ['https://h0.example'], attempt: 0 },
    { index: 1, electionId: id('9'), urls: ['https://r1.example'], attempt: 1 },
    null,
  ],
}

describe('group presentation', () => {
  it('sums only the tallies served, as hub-reported totals', () => {
    const rows = [
      shardRow(group, 0, null, { tally: ['3', '18446744073709551615'] } as never, null),
      shardRow(group, 1, null, null, 'result embargoed until the end'),
      shardRow(group, 2, null, { tally: ['1', '1'] } as never, null),
    ]
    expect(servedSum(rows)).toEqual({ totals: [4n, 18446744073709551616n], shards: 2 })
    expect(rows[1].url).toBe('https://r1.example')
    expect(rows[1].attempt).toBe(1)
    expect(rows[2].note).toMatch(/fork/)
  })

  it('finds a receipt election among the current shard elections only', () => {
    expect(shardOfElection(group, id('9').toUpperCase())).toBe(1)
    expect(shardOfElection(group, id('1'))).toBeNull()
  })
})

describe('group hubs (gate G5)', () => {
  it('contacts only the first URL that is a hub of this site', () => {
    const site = ['https://h1.example', 'https://r1.example']
    expect(siteHub(['https://x.example', 'https://r1.example/'], site)).toBe('https://r1.example')
    expect(siteHub(['https://x.example'], site)).toBeNull()
    expect(siteHub(['not a url'], site)).toBeNull()
  })

  it('names where the digest came from', () => {
    expect(digestOrigin('?digest=ab')).toBe('link')
    expect(digestOrigin('?digest=ab&from=hub')).toBe('hub')
  })
})
