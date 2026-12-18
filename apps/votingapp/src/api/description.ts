import { VerificationError, type MetadataDocument } from '@vocdoni/wardens-sdk'

/** An election's description as the pages may use it. Only `ok` carries labels. */
export type Description =
  | { status: 'ok'; doc: MetadataDocument }
  /** The election has none, or the hub is too old to keep one. */
  | { status: 'none' }
  /** The stored document is not the one the election id is bound to: never shown. */
  | { status: 'mismatch' }

interface MetadataApi {
  metadata(electionId: string, options?: { signal?: AbortSignal }): Promise<MetadataDocument | null>
}

/** Fetches and checks the description. A mismatch is a state to show, not an error page. */
export const loadDescription = async (api: MetadataApi, electionId: string, signal?: AbortSignal): Promise<Description> => {
  try {
    const doc = await api.metadata(electionId, { signal })
    return doc ? { status: 'ok', doc } : { status: 'none' }
  } catch (err) {
    if (err instanceof VerificationError && err.reason === 'metadata_mismatch') return { status: 'mismatch' }
    throw err
  }
}
