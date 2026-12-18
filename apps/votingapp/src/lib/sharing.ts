import type { ElectionState } from '@vocdoni/wardens-sdk'
import { withMetadataStored, type StoredElection } from '~store/elections'

export const DESCRIPTION_NOT_STORED = 'The description is not stored yet'

/**
 * What the share panel may do now. Links and invitations wait for the description: a voter who
 * arrived before it would find a vote without questions. Invitations also wait for the keys.
 */
export type ShareState =
  /** The hub does not have the description: retry the upload first. */
  | 'description'
  /** The wardens are still creating the keys: links can be handed out, mail cannot be sent. */
  | 'preparing'
  | 'open'
  /** Voting is over: the links no longer take ballots. */
  | 'closed'

export const shareState = (election: Pick<StoredElection, 'pendingMetadata'>, state: ElectionState | undefined): ShareState => {
  if (election.pendingMetadata) return 'description'
  if (state === 'ready') return 'open'
  return state === undefined || state === 'key_ceremony' ? 'preparing' : 'closed'
}

const fromHex = (hex: string) => Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16))

/**
 * Uploads the kept description again. `upload` is `organizer.uploadMetadata`: true once the hub
 * has the bytes. The election keeps its bytes until then, so the retry can be repeated.
 */
export const retryDescription = async (
  election: StoredElection,
  upload: (electionId: string, bytes: Uint8Array) => Promise<boolean>
): Promise<{ election: StoredElection; stored: boolean }> => {
  if (!election.pendingMetadata) return { election, stored: true }
  const stored = await upload(election.electionId, fromHex(election.pendingMetadata))
  return { election: stored ? withMetadataStored(election) : election, stored }
}
