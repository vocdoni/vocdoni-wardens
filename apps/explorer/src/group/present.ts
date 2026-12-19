import { normalizeHubUrl, type ElectionDetail, type Group, type ResultDetail } from '@vocdoni/wardens-sdk'

/** One shard as its hub serves it: `null` fields while unread or unreachable. */
export interface ShardRow {
  index: number
  electionId: string
  url: string | null
  attempt: number
  size: number
  state: ElectionDetail['state'] | null
  ballots: number | null
  /** `null` before the group's end (the hub embargoes it) or without a tally. */
  tally: string[] | null
  /** Why the row is incomplete, for the reader. */
  note: string | null
}

/** The sum of the tallies the hubs served, per field: hub-reported, never a result until `verify group` says complete. */
export const servedSum = (rows: readonly ShardRow[]): { totals: bigint[]; shards: number } => {
  const withTally = rows.filter((r) => r.tally !== null)
  const width = Math.max(0, ...withTally.map((r) => r.tally!.length))
  const totals = Array.from({ length: width }, () => 0n)
  for (const r of withTally) r.tally!.forEach((v, i) => (totals[i] += BigInt(v)))
  return { totals, shards: withTally.length }
}

/** The shard row of `group`'s shard `index` from what its hub served. */
export const shardRow = (
  group: Group,
  index: number,
  detail: ElectionDetail | null,
  result: ResultDetail | null,
  note: string | null,
): ShardRow => {
  const now = group.current[index]
  return {
    index,
    electionId: now?.electionId ?? group.shards[index]?.electionId ?? '',
    url: now?.urls[0] ?? null,
    attempt: now?.attempt ?? 0,
    size: group.shards[index]?.size ?? 0,
    state: detail?.state ?? null,
    ballots: detail ? detail.ballotCount : null,
    tally: result?.tally ?? null,
    note: now ? note : 'its reruns fork: no election to read',
  }
}

/** The shard a receipt's election belongs to, by the group's current elections: `null` if none. */
export const shardOfElection = (group: Group, electionId: string): number | null => {
  const id = electionId.toLowerCase()
  const i = group.current.findIndex((c) => c?.electionId === id)
  return i < 0 ? null : i
}

/** The first of a shard's URLs that is a hub of this site; the page contacts no other unasked. */
export const siteHub = (urls: readonly string[], configured: readonly string[]): string | null => {
  for (const raw of urls) {
    try {
      const url = normalizeHubUrl(raw)
      if (configured.includes(url)) return url
    } catch {
      // A URL the SDK refuses is never contacted.
    }
  }
  return null
}

/** `hub` when the digest came from a hub's own link or list (`from=hub`), `link` when the reader brought it. */
export const digestOrigin = (search: string): 'hub' | 'link' =>
  new URLSearchParams(search).get('from') === 'hub' ? 'hub' : 'link'
