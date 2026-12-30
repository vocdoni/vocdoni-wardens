import { describe, expect, it } from 'vitest'
import {
  ELECTIONS_STORAGE_KEY,
  electionsOfHub,
  findElection,
  linksCsv,
  loadElections,
  removeElection,
  saveElections,
  upsertElection,
  votersToInvite,
  voteLink,
  withMailResults,
  withMetadataStored,
  type StoredElection,
  type StoredVoter,
} from './elections'

const voter = (n: number, extra: Partial<StoredVoter> = {}): StoredVoter => ({
  seed: String(n).repeat(64),
  publicKey: `pk${n}`,
  voterId: `id${n}`,
  ...extra,
})

const election = (id: string, extra: Partial<StoredElection> = {}): StoredElection => ({
  hubUrl: 'http://localhost:8700',
  electionId: id,
  paramsHex: '00',
  title: 'Assembly',
  access: 'links',
  createdAt: '2026-12-18T10:00:00.000Z',
  end: '2026-12-19T10:00:00.000Z',
  organizer: { seed: 'aa', publicKey: 'bb' },
  voters: [voter(1), voter(2)],
  ...extra,
})

const memory = () => {
  const data = new Map<string, string>()
  return { getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v) }
}

describe('stored elections', () => {
  it('round-trips through storage and drops what it cannot read', () => {
    const storage = memory()
    saveElections(storage, [election('e1'), election('e2', { access: 'open', voters: [], maxVoters: 10 })])
    expect(loadElections(storage).map((e) => e.electionId)).toEqual(['e1', 'e2'])
    storage.setItem(ELECTIONS_STORAGE_KEY, JSON.stringify([election('e1'), { electionId: 'broken' }, { ...election('e3'), access: 'post' }]))
    expect(loadElections(storage).map((e) => e.electionId)).toEqual(['e1'])
    storage.setItem(ELECTIONS_STORAGE_KEY, 'not json')
    expect(loadElections(storage)).toEqual([])
    expect(loadElections(undefined)).toEqual([])
  })

  it('keeps elections per hub, newest first', () => {
    const other = election('e1', { hubUrl: 'http://other:8700' })
    const all = upsertElection(upsertElection([election('e1')], other), election('e2'))
    expect(all.map((e) => e.electionId)).toEqual(['e2', 'e1', 'e1'])
    expect(electionsOfHub(all, 'http://other:8700')).toEqual([other])
    expect(findElection(all, 'http://localhost:8700', 'e2')?.electionId).toBe('e2')
    expect(removeElection(all, 'http://localhost:8700', 'e1')).toHaveLength(2)
  })

  it('forgets the description’s bytes once they are stored', () => {
    const next = withMetadataStored(election('e1', { pendingMetadata: '7b7d' }))
    expect(next).not.toHaveProperty('pendingMetadata')
    expect(next.title).toBe('Assembly')
  })
})

describe('invitations', () => {
  const mailed = election('e1', {
    access: 'email',
    voters: [voter(1, { email: 'a@example.org' }), voter(2, { email: 'b@example.org' }), voter(3, { email: 'c@example.org' })],
  })

  it('records the gate’s answer per address', () => {
    const next = withMailResults(mailed, [
      { email: 'A@example.org', status: 'sent' },
      { email: 'b@example.org', status: 'failed', error: 'provider said no' },
    ])
    expect(next.voters.map((v) => v.mail)).toEqual(['sent', 'failed', undefined])
    expect(next.voters[1].mailError).toBe('provider said no')
  })

  it('asks again only for addresses never sent or failed', () => {
    const next = withMailResults(mailed, [
      { email: 'a@example.org', status: 'sent' },
      { email: 'b@example.org', status: 'failed' },
      { email: 'c@example.org', status: 'limit' },
    ])
    expect(votersToInvite(mailed).map((v) => v.email)).toEqual(['a@example.org', 'b@example.org', 'c@example.org'])
    expect(votersToInvite(next).map((v) => v.email)).toEqual(['b@example.org'])
    // A resend that works clears the earlier error.
    const again = withMailResults(next, [{ email: 'b@example.org', status: 'sent' }])
    expect(again.voters[1]).toMatchObject({ mail: 'sent', mailError: undefined })
    expect(votersToInvite(again)).toEqual([])
  })
})

describe('links', () => {
  it('puts the key after the fragment and the hub before it', () => {
    expect(voteLink('https://vote.example.org', 'e1', '', 'ab')).toBe('https://vote.example.org/vote/e1#ab')
    expect(voteLink('https://vote.example.org', 'e1', '?hub=h', 'ab')).toBe('https://vote.example.org/vote/e1?hub=h#ab')
    expect(voteLink('https://vote.example.org', 'e1', '')).toBe('https://vote.example.org/vote/e1')
  })

  it('exports one row per voter, quoting what a spreadsheet would split', () => {
    expect(linksCsv(election('e1'), 'https://v.example.org', '')).toBe(
      `voter,link\n1,https://v.example.org/vote/e1#${'1'.repeat(64)}\n2,https://v.example.org/vote/e1#${'2'.repeat(64)}\n`
    )
    const mailed = election('e1', { access: 'email', voters: [voter(1, { email: 'a,"b"@example.org' })] })
    expect(linksCsv(mailed, 'https://v.example.org', '').split('\n')[1]).toBe(`1,"a,""b""@example.org",https://v.example.org/vote/e1#${'1'.repeat(64)}`)
  })
})
