import { describe, expect, it } from 'vitest'
import {
  ELECTIONS_STORAGE_KEY,
  electionsOfHub,
  fieldLabels,
  loadElections,
  parseVotes,
  randomVotes,
  removeElection,
  saveElections,
  upsertElection,
  withCast,
  type StoredElection,
} from './elections'

const election = (over: Partial<StoredElection> = {}): StoredElection => ({
  hubUrl: 'http://localhost:8700',
  electionId: 'ab'.repeat(32),
  paramsHex: 'cd'.repeat(10),
  title: 'Lunch',
  createdAt: '2026-01-01T00:00:00.000Z',
  end: '2026-01-01T01:00:00.000Z',
  numFields: 2,
  maxValue: '1',
  fieldNames: ['Pizza', 'Sushi'],
  nu: 3,
  theta: 2,
  quorumQ: 2,
  organizer: { seed: '00'.repeat(32), publicKey: '11'.repeat(4) },
  voters: [{ name: 'Voter 1', seed: '22'.repeat(32), publicKey: '33'.repeat(4), voterId: '44'.repeat(32), weight: 1 }],
  externalVoterIds: [],
  ...over,
})

const memory = () => {
  const map = new Map<string, string>()
  return { getItem: (k: string) => map.get(k) ?? null, setItem: (k: string, v: string) => void map.set(k, v) }
}

describe('the election store', () => {
  it('round-trips through storage and drops what does not parse', () => {
    const storage = memory()
    saveElections(storage, [election()])
    expect(loadElections(storage)).toEqual([election()])
    storage.setItem(ELECTIONS_STORAGE_KEY, '{"not":"a list"}')
    expect(loadElections(storage)).toEqual([])
    storage.setItem(ELECTIONS_STORAGE_KEY, JSON.stringify([election(), { electionId: 'x' }, 5]))
    expect(loadElections(storage)).toEqual([election()])
    storage.setItem(ELECTIONS_STORAGE_KEY, 'garbage')
    expect(loadElections(storage)).toEqual([])
    expect(loadElections(undefined)).toEqual([])
  })

  it('drops a record missing a field the pages read', () => {
    const storage = memory()
    const noExternal: Partial<StoredElection> = election()
    delete noExternal.externalVoterIds
    const badVoter = election({ voters: [{ ...election().voters[0], seed: undefined as never }] })
    const badCast = election({ voters: [{ ...election().voters[0], lastCast: { pkgDigest: 'aa' } as never }] })
    storage.setItem(ELECTIONS_STORAGE_KEY, JSON.stringify([noExternal, badVoter, badCast, election()]))
    expect(loadElections(storage)).toEqual([election()])
  })

  it('upserts newest first, scoped by hub and id', () => {
    const a = election()
    const b = election({ electionId: 'ef'.repeat(32) })
    const aOther = election({ hubUrl: 'http://other:8700' })
    let list = upsertElection([], a)
    list = upsertElection(list, b)
    list = upsertElection(list, aOther)
    expect(list.map((e) => [e.hubUrl, e.electionId])).toEqual([
      [aOther.hubUrl, aOther.electionId],
      [b.hubUrl, b.electionId],
      [a.hubUrl, a.electionId],
    ])
    list = upsertElection(list, { ...a, title: 'Renamed' })
    expect(list).toHaveLength(3)
    expect(list[0].title).toBe('Renamed')
    expect(electionsOfHub(list, a.hubUrl).map((e) => e.electionId)).toEqual([a.electionId, b.electionId])
    expect(removeElection(list, a.hubUrl, a.electionId)).toHaveLength(2)
  })

  it('records a voter cast without touching the others', () => {
    const e = election({ voters: [election().voters[0], { ...election().voters[0], name: 'Voter 2' }] })
    const cast = {
      pkgDigest: '55'.repeat(32),
      castAt: 1,
      status: 'logged' as const,
      batchNo: 0,
      votes: ['1', '0'],
      receipt: '{}',
      recast: false,
    }
    const next = withCast(e, 1, cast)
    expect(next.voters[0].lastCast).toBeUndefined()
    expect(next.voters[1].lastCast).toEqual(cast)
    expect(e.voters[1].lastCast).toBeUndefined()
  })

  it('labels fields and checks ballots against the rules', () => {
    expect(fieldLabels(3, ['A', ' '])).toEqual(['A', 'Field 2', 'Field 3'])
    expect(parseVotes(['1', '0'], 2, '1')).toEqual({ votes: [1n, 0n] })
    expect(parseVotes(['1'], 2, '1')).toEqual({ error: 'a ballot has 2 fields' })
    expect(parseVotes(['2', '0'], 2, '1')).toEqual({ error: 'field 1 is above the maximum of 1' })
    expect(parseVotes(['1', '-1'], 2, '1')).toEqual({ error: 'field 2 must be a whole number' })
    expect(parseVotes(['1', '1.5'], 2, '1')).toEqual({ error: 'field 2 must be a whole number' })
    expect(parseVotes(['18446744073709551615'], 1, '18446744073709551615')).toEqual({ votes: [18446744073709551615n] })
  })

  it('draws random ballots within the rules', () => {
    const votes = randomVotes(4, '3', () => 0.999)
    expect(votes).toEqual(['3', '3', '3', '3'])
    expect(randomVotes(2, '3', () => 0)).toEqual(['0', '0'])
    expect(parseVotes(randomVotes(3, '18446744073709551615'), 3, '18446744073709551615')).toHaveProperty('votes')
  })
})
