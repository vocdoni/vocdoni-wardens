export const ELECTIONS_STORAGE_KEY = 'wardens-votingapp.elections.v1'

/** A voter this app made up for an election: a throwaway key and what it cast last. */
export interface StoredVoter {
  name: string
  /** The ML-DSA-65 seed, hex. A demo key for a test network: it lives in this browser's storage. */
  seed: string
  publicKey: string
  voterId: string
  weight: number
  lastCast?: StoredCast
}

export interface StoredCast {
  pkgDigest: string
  castAt: number
  status: 'logged' | 'quarantined'
  batchNo: number | null
  /** One decimal string per field. */
  votes: string[]
  /** `serializeReceipt` output: what the voter keeps. */
  receipt: string
  recast: boolean
}

/** An election created from this browser, with the keys that can act on it. */
export interface StoredElection {
  hubUrl: string
  electionId: string
  paramsHex: string
  /** A local label only: the protocol has no election title. */
  title: string
  createdAt: string
  end: string
  numFields: number
  /** Decimal string. */
  maxValue: string
  fieldNames: string[]
  nu: number
  theta: number
  quorumQ: number
  organizer: { seed: string; publicKey: string }
  voters: StoredVoter[]
  /** Voter ids added to the census by hand; this app holds no key for them. */
  externalVoterIds: string[]
}

export type StoredElections = StoredElection[]

type StorageLike = Pick<Storage, 'getItem' | 'setItem'>

const isRecord = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object'
const isStrings = (value: unknown): value is string[] => Array.isArray(value) && value.every((v) => typeof v === 'string')

const isVoter = (value: unknown): value is StoredVoter =>
  isRecord(value) &&
  typeof value.name === 'string' &&
  typeof value.seed === 'string' &&
  typeof value.publicKey === 'string' &&
  typeof value.voterId === 'string' &&
  typeof value.weight === 'number' &&
  (value.lastCast === undefined ||
    (isRecord(value.lastCast) && typeof value.lastCast.pkgDigest === 'string' && isStrings(value.lastCast.votes)))

// Every field the pages read: a record that passes here must not throw when shown.
const isElection = (value: unknown): value is StoredElection =>
  isRecord(value) &&
  ['hubUrl', 'electionId', 'paramsHex', 'title', 'createdAt', 'end', 'maxValue'].every((k) => typeof value[k] === 'string') &&
  ['numFields', 'nu', 'theta', 'quorumQ'].every((k) => typeof value[k] === 'number') &&
  isStrings(value.fieldNames) &&
  isStrings(value.externalVoterIds) &&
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

/** Records a voter's latest cast. */
export const withCast = (election: StoredElection, voterIndex: number, cast: StoredCast): StoredElection => ({
  ...election,
  voters: election.voters.map((v, i) => (i === voterIndex ? { ...v, lastCast: cast } : v)),
})

/** Field labels for display: the given names, padded with "Field n". */
export const fieldLabels = (numFields: number, names: readonly string[] = []): string[] =>
  Array.from({ length: numFields }, (_, i) => names[i]?.trim() || `Field ${i + 1}`)

/**
 * A ballot's values as integers in range, or the reason they are not. The SDK checks the same
 * rules in WASM (`BallotRuleError`); this keeps a wrong value from reaching it at all.
 */
export const parseVotes = (
  raw: readonly string[],
  numFields: number,
  maxValue: string
): { votes: bigint[] } | { error: string } => {
  if (raw.length !== numFields) return { error: `a ballot has ${numFields} fields` }
  const max = BigInt(maxValue)
  const votes: bigint[] = []
  for (const [i, text] of raw.entries()) {
    const t = text.trim()
    if (!/^\d+$/.test(t)) return { error: `field ${i + 1} must be a whole number` }
    const v = BigInt(t)
    if (v > max) return { error: `field ${i + 1} is above the maximum of ${maxValue}` }
    votes.push(v)
  }
  return { votes }
}

/** A random ballot within the rules, for filling the log quickly. */
export const randomVotes = (numFields: number, maxValue: string, random: () => number = Math.random): string[] => {
  const max = Number(BigInt(maxValue) > 1_000_000n ? 1_000_000n : BigInt(maxValue))
  return Array.from({ length: numFields }, () => String(Math.floor(random() * (max + 1))))
}
