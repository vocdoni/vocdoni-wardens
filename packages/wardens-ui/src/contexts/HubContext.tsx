import { useQuery, useQueryClient } from '@tanstack/react-query'
import { WardensSDK, describeTrustedWardens, normalizeHubUrl, type WardensRuntime } from '@vocdoni/wardens-sdk'
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { storageKeys, type AppConfig } from '../app'
import {
  defaultHubUrl,
  readHubSources,
  resolveHubUrl,
  resolveHubs,
  type HubPreset,
} from '../config/hubs'
import {
  effectiveSelection,
  loadTrust,
  resolveTrust,
  saveTrust,
  selectList,
  withSelection,
  withUserList,
  withoutUserList,
  type ConfigListState,
  type Fingerprint,
  type HubTrust,
  type ResolvedTrust,
  type StoredUserList,
  type TrustSelection,
} from '../config/trustStore'
import { fetchConfigList } from '../config/fetchList'

interface HubContextType {
  app: AppConfig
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
  /** The SDK of the current hub and resolved trust anchor, with the anchor's list if there is one. */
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
    /** Called by what shows or uses the fingerprint; until then the WASM is not loaded. */
    needFingerprint: () => void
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

interface HubProviderProps {
  app: AppConfig
  /** The runtime of checks and list fingerprints; the SDK's default when unset. */
  runtime?: WardensRuntime
  children: ReactNode
}

export const HubProvider = ({ app, runtime, children }: HubProviderProps) => {
  const keys = useMemo(() => storageKeys(app.storagePrefix), [app.storagePrefix])
  const sources = useMemo(() => readHubSources(keys.hub), [keys])
  const hubs = useMemo(() => resolveHubs(sources), [sources])
  const [hubUrl, setHubUrlState] = useState(() => resolveHubUrl(sources))
  const [custom, setCustom] = useState(() => resolveHubUrl(sources) !== defaultHubUrl(sources))
  const [trustState, setTrustState] = useState(() => loadTrust(storage(), keys.trust))
  const queryClient = useQueryClient()

  const setHubUrl = useCallback(
    (raw: string) => {
      const next = normalizeHubUrl(raw)
      setHubUrlState(next)
      setCustom(next !== defaultHubUrl(sources))
      try {
        storage()?.setItem(keys.hub, next)
      } catch {
        // Persistence is best effort; the in-memory value still applies.
      }
      void queryClient.invalidateQueries()
    },
    [queryClient, sources, keys]
  )

  const resetHubUrl = useCallback(() => {
    try {
      storage()?.removeItem(keys.hub)
    } catch {
      // Nothing to forget.
    }
    setHubUrlState(defaultHubUrl(sources))
    setCustom(false)
    void queryClient.invalidateQueries()
  }, [queryClient, sources, keys])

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

  const selected = useMemo(
    () => selectList(stored, preset, configList, app.noun),
    [stored, preset, configList, app.noun]
  )
  const selectedText = selected.status === 'ready' ? selected.text : undefined

  // The fingerprint shown before a run is the WASM's, from the parse every check does. It loads the
  // module, so it waits until a trust summary or a check needs it (SDK spec §1: load on first use).
  const [fingerprintWanted, setFingerprintWanted] = useState(false)
  const needFingerprint = useCallback(() => setFingerprintWanted(true), [])
  const describeQuery = useQuery({
    queryKey: ['trusted-describe', selectedText],
    queryFn: async () => {
      const text = selectedText as string
      return { text, ...(await describeTrustedWardens(text, { runtime })) }
    },
    enabled: fingerprintWanted && selectedText !== undefined,
    staleTime: Infinity,
    retry: false,
  })
  const { data: described, error: describeError } = describeQuery
  const fingerprint = useMemo(
    (): Fingerprint =>
      describeError
        ? { status: 'error', message: describeError.message }
        : described
          ? { status: 'ready', ...described }
          : { status: 'loading' },
    [described, describeError]
  )
  const resolved = useMemo(() => resolveTrust(selected, fingerprint), [selected, fingerprint])

  // One SDK per hub and anchor: a check can only use the list it was built with.
  const anchorText = resolved.status === 'ready' ? resolved.text : undefined
  const anchorSource = resolved.status === 'ready' ? resolved.source : undefined
  const sdk = useMemo(
    () =>
      new WardensSDK({
        hubUrl,
        runtime,
        ...(anchorText !== undefined && { trustedWardens: anchorText, trustSource: anchorSource }),
      }),
    [hubUrl, runtime, anchorText, anchorSource]
  )
  // Destroyed when replaced, not on cleanup: StrictMode reruns effects with the same instance.
  const previous = useRef<WardensSDK>()
  useEffect(() => {
    if (previous.current !== sdk) void previous.current?.destroy()
    previous.current = sdk
    // A run awaits init() again, which retries one that failed.
    sdk.init().catch(() => undefined)
  }, [sdk])

  const update = useCallback((change: (state: typeof trustState) => typeof trustState) => {
    setTrustState((state) => {
      const next = change(state)
      saveTrust(storage(), keys.trust, next)
      return next
    })
  }, [keys])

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
      needFingerprint,
    }),
    [stored, selection, resolved, hubUrl, update, needFingerprint]
  )

  const value = useMemo(
    () => ({ app, hubUrl, preset, hubs, custom, setHubUrl, resetHubUrl, sdk, trust }),
    [app, hubUrl, preset, hubs, custom, setHubUrl, resetHubUrl, sdk, trust]
  )
  return <HubContext.Provider value={value}>{children}</HubContext.Provider>
}

export const useHub = () => {
  const ctx = useContext(HubContext)
  if (!ctx) throw new Error('useHub must be used within HubProvider')
  return ctx
}
