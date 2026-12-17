import { parseTrustedWardens } from '@vocdoni/wardens-sdk'
import type { HubPreset } from '~config/hubs'

export const TRUST_STORAGE_KEY = 'wardens-explorer.trust.v1'

/** Which anchor a hub's checks use. `none`: no list, so only a self-consistency check is offered. */
export type TrustSelection = 'user' | 'config' | 'none'

/** A list the reader pasted or uploaded, with where it came from. */
export interface StoredUserList {
  text: string
  wardens: number
  origin: 'paste' | 'upload'
  fileName?: string
  savedAt: string
}

export interface HubTrust {
  selection?: TrustSelection
  user?: StoredUserList
}

/** Trust settings per hub URL. A hub never inherits another hub's list. */
export type TrustState = Record<string, HubTrust>

export const loadTrust = (storage: Pick<Storage, 'getItem'> | undefined): TrustState => {
  try {
    const parsed: unknown = JSON.parse(storage?.getItem(TRUST_STORAGE_KEY) ?? '{}')
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as TrustState) : {}
  } catch {
    return {}
  }
}

export const saveTrust = (storage: Pick<Storage, 'setItem'> | undefined, state: TrustState) => {
  try {
    storage?.setItem(TRUST_STORAGE_KEY, JSON.stringify(state))
  } catch {
    // Best effort: the in-memory state still applies to this session.
  }
}

/**
 * Stores a list for one hub and selects it. Throws `TrustAnchorError` on a malformed list, leaving
 * the state as it was.
 */
export const withUserList = (
  state: TrustState,
  hubUrl: string,
  text: string,
  origin: StoredUserList['origin'],
  fileName?: string,
  now: Date = new Date()
): TrustState => {
  const wardens = parseTrustedWardens(text)
  const user: StoredUserList = {
    text,
    wardens: wardens.length,
    origin,
    fileName,
    savedAt: now.toISOString(),
  }
  return { ...state, [hubUrl]: { selection: 'user', user } }
}

/** Removes a hub's list. The selection becomes `none`: removal never switches to another list. */
export const withoutUserList = (state: TrustState, hubUrl: string): TrustState => ({
  ...state,
  [hubUrl]: { selection: 'none' },
})

export const withSelection = (state: TrustState, hubUrl: string, selection: TrustSelection): TrustState => ({
  ...state,
  [hubUrl]: { ...state[hubUrl], selection },
})

/**
 * The selection in force for a hub. Without an explicit choice: the reader's list if there is
 * one, else the operator's, else none. An explicit choice is returned even when its list is
 * missing, so that the caller reports the problem instead of using another list.
 */
export const effectiveSelection = (trust: HubTrust | undefined, preset: HubPreset | undefined): TrustSelection => {
  if (trust?.selection) return trust.selection
  if (trust?.user) return 'user'
  return preset?.trustedListUrl ? 'config' : 'none'
}

/** The selected list before the WASM has read it: the text a check would be given. */
export type SelectedList =
  | { status: 'ready'; source: 'user' | 'config'; text: string; provenance: string }
  | { status: 'loading'; source: 'config' }
  | { status: 'error'; source: 'user' | 'config'; message: string }
  | { status: 'none' }

/** What a check would be anchored on right now. */
export type ResolvedTrust =
  | {
      status: 'ready'
      source: 'user' | 'config'
      text: string
      /** From the WASM, which parses the list as a check does. */
      sha256: string
      wardens: number
      /** Where the list came from, for display. */
      provenance: string
    }
  | { status: 'loading'; source: 'user' | 'config' }
  | { status: 'error'; source: 'user' | 'config'; message: string }
  | { status: 'none' }

/** The WASM's reading of a list text (`describeTrustedWardens`). */
export type Fingerprint =
  | { status: 'loading' }
  | { status: 'error'; message: string }
  | { status: 'ready'; text: string; count: number; sha256: string }

/** The outcome of fetching the operator's list. */
export type ConfigListState =
  | { status: 'loading' }
  | { status: 'error'; message: string }
  | { status: 'ready'; text: string; url: string }

const describeUser = (user: StoredUserList) =>
  user.origin === 'upload' ? `uploaded by you${user.fileName ? ` (${user.fileName})` : ''}` : 'pasted by you'

const ownerOf = (source: 'user' | 'config') => (source === 'user' ? 'Your trusted list' : "The operator's list")

/**
 * The selected list. A selected list that is missing or malformed is an error, never a reason to
 * fall back to the other list or to the hub.
 */
export const selectList = (
  trust: HubTrust | undefined,
  preset: HubPreset | undefined,
  configList: ConfigListState | undefined
): SelectedList => {
  const selection = effectiveSelection(trust, preset)
  if (selection === 'none') return { status: 'none' }

  if (selection === 'user') {
    const user = trust?.user
    if (!user) return { status: 'error', source: 'user', message: 'Your trusted list for this hub is missing.' }
    try {
      parseTrustedWardens(user.text)
      return { status: 'ready', source: 'user', text: user.text, provenance: describeUser(user) }
    } catch (err) {
      return { status: 'error', source: 'user', message: `Your trusted list is malformed: ${(err as Error).message}` }
    }
  }

  if (!preset?.trustedListUrl) {
    return { status: 'error', source: 'config', message: 'This explorer supplies no trusted list for this hub.' }
  }
  if (!configList || configList.status === 'loading') return { status: 'loading', source: 'config' }
  if (configList.status === 'error') {
    const message = `The operator's list could not be loaded: ${configList.message}`
    return { status: 'error', source: 'config', message }
  }
  try {
    parseTrustedWardens(configList.text)
    return {
      status: 'ready',
      source: 'config',
      text: configList.text,
      provenance: `supplied by this explorer's operator (${configList.url})`,
    }
  } catch (err) {
    return { status: 'error', source: 'config', message: `The operator's list is malformed: ${(err as Error).message}` }
  }
}

/**
 * The anchor with the size and SHA-256 the WASM read from it. A fingerprint of any other text is
 * not this list's, so the list stays loading until its own arrives.
 */
export const resolveTrust = (selected: SelectedList, fingerprint: Fingerprint): ResolvedTrust => {
  if (selected.status !== 'ready') return selected
  const { source } = selected
  if (fingerprint.status === 'error') {
    return { status: 'error', source, message: `${ownerOf(source)} could not be read: ${fingerprint.message}` }
  }
  if (fingerprint.status === 'loading' || fingerprint.text !== selected.text) return { status: 'loading', source }
  return { ...selected, sha256: fingerprint.sha256, wardens: fingerprint.count }
}
