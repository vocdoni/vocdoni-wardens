import { useQuery, useQueryClient } from '@tanstack/react-query'
import { WardensSDK, normalizeHubUrl } from '@vocdoni/wardens-sdk'
import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'
import {
  HUB_STORAGE_KEY,
  defaultHubUrl,
  readHubSources,
  resolveHubUrl,
  resolveHubs,
  type HubPreset,
} from '~config/hubs'
import {
  effectiveSelection,
  loadTrust,
  resolveTrust,
  saveTrust,
  withSelection,
  withUserList,
  withoutUserList,
  type ConfigListState,
  type HubTrust,
  type ResolvedTrust,
  type StoredUserList,
  type TrustSelection,
} from '~config/trustStore'
import { getVerifier } from '~verify/client'

interface HubContextType {
  hubUrl: string
  /** The preset this hub URL matches, if the operator configured one. */
  preset?: HubPreset
  hubs: HubPreset[]
  /** Whether the hub URL is the reader's own setting rather than the configured default. */
  custom: boolean
  /** Switches hub and remembers it in this browser. Throws on an invalid URL. */
  setHubUrl: (url: string) => void
  /** Forgets the reader's setting and returns to the configured default. */
  resetHubUrl: () => void
  /** The SDK bound to the current hub. */
  sdk: WardensSDK
  trust: {
    stored: HubTrust | undefined
    selection: TrustSelection
    /** The anchor a check would use now. */
    resolved: ResolvedTrust
    /** Stores a pasted or uploaded list for this hub and selects it. Throws when malformed. */
    saveUserList: (text: string, origin: StoredUserList['origin'], fileName?: string) => void
    removeUserList: () => void
    select: (selection: TrustSelection) => void
  }
}

const HubContext = createContext<HubContextType | undefined>(undefined)

const storage = () => {
  try {
    return window.localStorage
  } catch {
    return undefined
  }
}

const fetchConfigList = async (url: string): Promise<string> => {
  let response: Response
  try {
    response = await fetch(url, { redirect: 'error' })
  } catch {
    throw new Error('the list URL is unreachable')
  }
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  return response.text()
}

export const HubProvider = ({ children }: { children: ReactNode }) => {
  const sources = useMemo(readHubSources, [])
  const hubs = useMemo(() => resolveHubs(sources), [sources])
  const [hubUrl, setHubUrlState] = useState(() => resolveHubUrl(sources))
  const [custom, setCustom] = useState(() => resolveHubUrl(sources) !== defaultHubUrl(sources))
  const [trustState, setTrustState] = useState(() => loadTrust(storage()))
  const queryClient = useQueryClient()

  const setHubUrl = useCallback(
    (raw: string) => {
      const next = normalizeHubUrl(raw)
      setHubUrlState(next)
      setCustom(next !== defaultHubUrl(sources))
      try {
        storage()?.setItem(HUB_STORAGE_KEY, next)
      } catch {
        // Persistence is best effort; the in-memory value still applies.
      }
      void queryClient.invalidateQueries()
    },
    [queryClient, sources]
  )

  const resetHubUrl = useCallback(() => {
    try {
      storage()?.removeItem(HUB_STORAGE_KEY)
    } catch {
      // Nothing to forget.
    }
    setHubUrlState(defaultHubUrl(sources))
    setCustom(false)
    void queryClient.invalidateQueries()
  }, [queryClient, sources])

  const sdk = useMemo(() => new WardensSDK({ hubUrl, verifier: getVerifier() }), [hubUrl])

  const preset = hubs.find((h) => h.url === hubUrl)
  const stored = trustState[hubUrl]
  const selection = effectiveSelection(stored, preset)
  const listUrl = preset?.trustedListUrl

  // Fetched only while it is the selected source; what is shown before a run is what the run uses.
  const configQuery = useQuery({
    queryKey: ['trusted-list', listUrl],
    queryFn: () => fetchConfigList(listUrl as string),
    enabled: selection === 'config' && Boolean(listUrl),
    staleTime: Infinity,
    retry: 1,
  })

  const { data: listText, error: listError } = configQuery
  const configList = useMemo((): ConfigListState | undefined => {
    if (!listUrl) return undefined
    if (listError) return { status: 'error', message: listError.message }
    return listText !== undefined ? { status: 'ready', text: listText, url: listUrl } : { status: 'loading' }
  }, [listUrl, listText, listError])

  const resolved = useMemo(() => resolveTrust(stored, preset, configList), [stored, preset, configList])

  const update = useCallback((change: (state: typeof trustState) => typeof trustState) => {
    setTrustState((state) => {
      const next = change(state)
      saveTrust(storage(), next)
      return next
    })
  }, [])

  const trust = useMemo(
    () => ({
      stored,
      selection,
      resolved,
      saveUserList: (text: string, origin: StoredUserList['origin'], fileName?: string) => {
        // Validate before touching state, so a malformed list throws to the caller.
        withUserList({}, hubUrl, text, origin, fileName)
        update((state) => withUserList(state, hubUrl, text, origin, fileName))
      },
      removeUserList: () => update((state) => withoutUserList(state, hubUrl)),
      select: (next: TrustSelection) => update((state) => withSelection(state, hubUrl, next)),
    }),
    [stored, selection, resolved, hubUrl, update]
  )

  const value = useMemo(
    () => ({ hubUrl, preset, hubs, custom, setHubUrl, resetHubUrl, sdk, trust }),
    [hubUrl, preset, hubs, custom, setHubUrl, resetHubUrl, sdk, trust]
  )
  return <HubContext.Provider value={value}>{children}</HubContext.Provider>
}

export const useHub = () => {
  const ctx = useContext(HubContext)
  if (!ctx) throw new Error('useHub must be used within HubProvider')
  return ctx
}
