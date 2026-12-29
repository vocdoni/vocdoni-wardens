import { normalizeHubUrl, type Group } from '@vocdoni/wardens-sdk'

/** What a verified group link left for the shard's voter page (SPEC.md "Election groups"). */
export interface GroupContext {
  groupId: string
  manifestDigest: string
  shard: number
  shards: number
  hub: string
}

const key = (electionId: string) => `wardens-votingapp.group.${electionId}`

/** The first URL of a shard that is a hub this site uses: the app follows no other. */
export const shardHub = (urls: readonly string[], configured: readonly string[]): string | null => {
  for (const raw of urls) {
    try {
      const url = normalizeHubUrl(raw)
      if (configured.includes(url)) return url
    } catch {
      // A URL the SDK refuses is never followed.
    }
  }
  return null
}

/**
 * The shard a link points at: the hash rule's `computed` one, or under the district rule the
 * link's `?shard=` (0-based), which must name a shard of the group. `null`: no valid shard.
 */
export const linkShard = (group: Pick<Group, 'rule' | 'shards'>, computed: number | null, search: string): number | null => {
  if (group.rule === 'hash') return computed
  const raw = new URLSearchParams(search).get('shard')
  if (raw === null || !/^\d+$/.test(raw)) return null
  const n = Number(raw)
  return n < group.shards.length ? n : null
}

export const saveGroupContext = (storage: Storage, electionId: string, ctx: GroupContext) => {
  try {
    storage.setItem(key(electionId), JSON.stringify(ctx))
  } catch {
    // Without storage the shard page shows the description's claim as unverified.
  }
}

/** The context a verified group link stored for this election, if its description names the same group. */
export const loadGroupContext = (storage: Storage, electionId: string, claimedGroupId: string | undefined): GroupContext | null => {
  try {
    const ctx = JSON.parse(storage.getItem(key(electionId)) ?? 'null') as GroupContext | null
    return ctx && claimedGroupId && ctx.groupId === claimedGroupId ? ctx : null
  } catch {
    return null
  }
}
