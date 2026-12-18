/** What a voter's browser keeps: open-mode keys, and the code and choices of the last ballot it sent. */
export const VOTER_STORAGE_KEY = 'wardens-votingapp.voter.v1'

/** The key this browser made for an open election, and the gate's pass for it. */
export interface OpenKey {
  seed: string
  publicKey: string
  voterId: string
  /** The CSP credential, hex. Asked again from the gate when it is missing. */
  credential?: string
}

export interface LastVote {
  code: string
  at: number
  /** The choices of that ballot, by question. They stay on this device, to show and pre-fill a change of vote. */
  answers?: number[][]
  /** This ballot replaced an earlier one, whose code now reads as replaced. */
  replaced?: boolean
  /** Its package digest, to follow it after a reload. */
  pkgDigest?: string
  /** queued: sent, not stored by the wardens yet. Missing: stored (votes kept before the queue). */
  state?: 'queued' | 'stored' | 'refused'
  /** The hub's refusal reason, for `refused`. */
  reason?: string
}

interface VoterState {
  open: Record<string, OpenKey>
  votes: Record<string, LastVote>
}

type StorageLike = Pick<Storage, 'getItem' | 'setItem'>

const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

const load = (storage: StorageLike | undefined): VoterState => {
  try {
    const parsed: unknown = JSON.parse(storage?.getItem(VOTER_STORAGE_KEY) ?? '{}')
    if (isRecord(parsed) && isRecord(parsed.open) && isRecord(parsed.votes)) return parsed as unknown as VoterState
  } catch {
    // Unreadable state is the same as none.
  }
  return { open: {}, votes: {} }
}

const save = (storage: StorageLike | undefined, state: VoterState) => {
  try {
    storage?.setItem(VOTER_STORAGE_KEY, JSON.stringify(state))
  } catch {
    // Best effort: the voter can still vote, the page just forgets on reload.
  }
}

const electionKey = (hubUrl: string, electionId: string) => `${hubUrl}|${electionId}`

export const loadOpenKey = (storage: StorageLike | undefined, hubUrl: string, electionId: string): OpenKey | undefined => {
  const key = load(storage).open[electionKey(hubUrl, electionId)]
  return isRecord(key) && typeof key.seed === 'string' && typeof key.voterId === 'string' ? key : undefined
}

export const saveOpenKey = (storage: StorageLike | undefined, hubUrl: string, electionId: string, key: OpenKey) => {
  const state = load(storage)
  save(storage, { ...state, open: { ...state.open, [electionKey(hubUrl, electionId)]: key } })
}

// Keyed by voter: several people may open their links in one browser.
const voteKey = (hubUrl: string, electionId: string, voterId: string) => `${electionKey(hubUrl, electionId)}|${voterId}`

export const loadLastVote = (
  storage: StorageLike | undefined,
  hubUrl: string,
  electionId: string,
  voterId: string
): LastVote | undefined => {
  const vote = load(storage).votes[voteKey(hubUrl, electionId, voterId)]
  if (!isRecord(vote) || typeof vote.code !== 'string' || typeof vote.at !== 'number') return undefined
  const { answers } = vote
  const listed = Array.isArray(answers) && answers.every((a) => Array.isArray(a) && a.every((i) => Number.isInteger(i)))
  const state = vote.state === 'queued' || vote.state === 'stored' || vote.state === 'refused' ? vote.state : undefined
  return {
    code: vote.code,
    at: vote.at,
    ...(listed ? { answers: answers as number[][] } : {}),
    ...(vote.replaced === true ? { replaced: true } : {}),
    ...(typeof vote.pkgDigest === 'string' ? { pkgDigest: vote.pkgDigest } : {}),
    ...(state ? { state } : {}),
    ...(typeof vote.reason === 'string' ? { reason: vote.reason } : {}),
  }
}

export const saveLastVote = (
  storage: StorageLike | undefined,
  hubUrl: string,
  electionId: string,
  voterId: string,
  vote: LastVote
) => {
  const state = load(storage)
  save(storage, { ...state, votes: { ...state.votes, [voteKey(hubUrl, electionId, voterId)]: vote } })
}

/** Drops the remembered choices of a voter's last ballot; its verification code stays. */
export const forgetChoices = (storage: StorageLike | undefined, hubUrl: string, electionId: string, voterId: string): LastVote | undefined => {
  const vote = loadLastVote(storage, hubUrl, electionId, voterId)
  if (!vote) return undefined
  const kept: LastVote = { ...vote }
  delete kept.answers
  saveLastVote(storage, hubUrl, electionId, voterId, kept)
  return kept
}

const SEED = /^[0-9a-f]{64}$/

/** The voter key of a personal link: 64 hex characters after `#`, or nothing. */
export const seedFromFragment = (hash: string): string | undefined => {
  const text = hash.replace(/^#/, '').trim().toLowerCase()
  return SEED.test(text) ? text : undefined
}
