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
  /** The packed lanes; `null` before the group's end (the hub embargoes it) or without a tally. */
  tally: string[] | null
  /** `tally` per ballot field, decoded with the shard's own policy; `null` when it cannot be. */
  fields: string[] | null
  /** Why the row is incomplete, for the reader. */
  note: string | null
}

/**
 * The sum per ballot field of the tallies the hubs served, each decoded with its shard's policy
 * (shards can pack differently, so lanes never add up): hub-reported, never a result until
 * `verify group` says complete.
 */
export const servedSum = (rows: readonly ShardRow[]): { totals: bigint[]; shards: number } => {
  const decoded = rows.filter((r) => r.fields !== null)
  const width = Math.max(0, ...decoded.map((r) => r.fields!.length))
  const totals = Array.from({ length: width }, () => 0n)
  for (const r of decoded) r.fields!.forEach((v, i) => (totals[i] += BigInt(v)))
  return { totals, shards: decoded.length }
}

/** `verify group`'s per-field totals, from its outcome; `null` when it has none. */
export const groupTotals = (outcome: unknown): string[] | null => {
  const totals = (outcome as { totals?: unknown } | null)?.totals
  return Array.isArray(totals) ? totals.map(String) : null
}

/** The shard row of `group`'s shard `index` from what its hub served. */
export const shardRow = (
  group: Group,
  index: number,
  detail: ElectionDetail | null,
  result: ResultDetail | null,
  note: string | null,
  fields: string[] | null = null,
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
    fields: result?.tally ? fields : null,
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
