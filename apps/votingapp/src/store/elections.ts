import type { AccessMode } from '@vocdoni/wardens-sdk'

export const ELECTIONS_STORAGE_KEY = 'wardens-votingapp.elections.v2'

/** How the gate answered for a voter's invitation mail. */
export type MailStatus = 'sent' | 'limit' | 'failed'

/** A voter the organizer's browser made a key for: one personal link, by hand or by mail. */
export interface StoredVoter {
  /** The ML-DSA-65 seed, hex: the link's fragment. Kept unencrypted, for a test network. */
  seed: string
  publicKey: string
  voterId: string
  /** E-mail access: where the link is sent. */
  email?: string
  mail?: MailStatus
  mailError?: string
}

/** An election created from this browser, with the keys that can act on it. */
export interface StoredElection {
  hubUrl: string
  electionId: string
  paramsHex: string
  title: string
  access: AccessMode
  createdAt: string
  end: string
  organizer: { seed: string; publicKey: string }
  /** Links and e-mail access; empty for open access. */
  voters: StoredVoter[]
  /** Open access: how many people may take part. */
  maxVoters?: number
  /** The description's bytes, hex, kept until the hub has stored them. */
  pendingMetadata?: string
}

export type StoredElections = StoredElection[]

type StorageLike = Pick<Storage, 'getItem' | 'setItem'>

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object'

const isVoter = (value: unknown): value is StoredVoter =>
  isRecord(value) && ['seed', 'publicKey', 'voterId'].every((k) => typeof value[k] === 'string')

// Every field the pages read: a record that passes here must not throw when shown.
const isElection = (value: unknown): value is StoredElection =>
  isRecord(value) &&
  ['hubUrl', 'electionId', 'paramsHex', 'title', 'createdAt', 'end'].every((k) => typeof value[k] === 'string') &&
  ['links', 'email', 'open'].includes(value.access as string) &&
  isRecord(value.organizer) &&
  typeof value.organizer.seed === 'string' &&
  typeof value.organizer.publicKey === 'string' &&
  Array.isArray(value.voters) &&
  value.voters.every(isVoter)

/** The stored elections; anything unreadable is dropped rather than thrown. */
export const loadElections = (storage: StorageLike | undefined): StoredElections => {
  try {
    const parsed: unknown = JSON.parse(storage?.getItem(ELECTIONS_STORAGE_KEY) ?? '[]')
    return Array.isArray(parsed) ? parsed.filter(isElection) : []
  } catch {
    return []
  }
}

export const saveElections = (storage: StorageLike | undefined, elections: StoredElections) => {
  try {
    storage?.setItem(ELECTIONS_STORAGE_KEY, JSON.stringify(elections))
  } catch {
    // Best effort: the in-memory state still applies to this session.
  }
}

/** Adds or replaces an election, newest first. */
export const upsertElection = (elections: StoredElections, election: StoredElection): StoredElections => [
  election,
  ...elections.filter((e) => !(e.hubUrl === election.hubUrl && e.electionId === election.electionId)),
]

export const removeElection = (elections: StoredElections, hubUrl: string, electionId: string): StoredElections =>
  elections.filter((e) => !(e.hubUrl === hubUrl && e.electionId === electionId))

export const findElection = (elections: StoredElections, hubUrl: string, electionId: string): StoredElection | undefined =>
  elections.find((e) => e.hubUrl === hubUrl && e.electionId === electionId)

/** The elections created against one hub. Keys never cross hubs. */
export const electionsOfHub = (elections: StoredElections, hubUrl: string): StoredElections =>
  elections.filter((e) => e.hubUrl === hubUrl)

/** The description is on the hub: nothing is left to retry. */
export const withMetadataStored = (election: StoredElection): StoredElection => {
  const next = { ...election }
  delete next.pendingMetadata
  return next
}

/** Records the gate's answer per address. Addresses the answer does not name keep their status. */
export const withMailResults = (
  election: StoredElection,
  results: readonly { email: string; status: MailStatus; error?: string }[]
): StoredElection => ({
  ...election,
  voters: election.voters.map((v) => {
    const result = results.find((r) => r.email.toLowerCase() === v.email?.toLowerCase())
    if (!result) return v
    return { ...v, mail: result.status, mailError: result.error }
  }),
})

/** The voters an invitation request should carry: never sent, or failed. `limit` cannot be retried. */
export const votersToInvite = (election: StoredElection): StoredVoter[] =>
  election.voters.filter((v) => v.email && (v.mail === undefined || v.mail === 'failed'))

/** The voter page's address: the key travels after `#`, which browsers never send to a server. */
export const voteLink = (origin: string, electionId: string, query: string, seed?: string) =>
  `${origin}/vote/${electionId}${query}${seed ? `#${seed}` : ''}`

const csvCell = (text: string) => (/[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text)

/** The personal links as a CSV file: one row per voter. */
export const linksCsv = (election: StoredElection, origin: string, query: string): string =>
  [
    ['voter', ...(election.access === 'email' ? ['email'] : []), 'link'],
    ...election.voters.map((v, i) => [
      String(i + 1),
      ...(election.access === 'email' ? [v.email ?? ''] : []),
      voteLink(origin, election.electionId, query, v.seed),
    ]),
  ]
    .map((row) => row.map(csvCell).join(','))
    .join('\n') + '\n'
