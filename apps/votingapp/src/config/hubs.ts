import { normalizeHubUrl } from '@vocdoni/wardens-sdk'

export const DEFAULT_HUB_URL = 'http://localhost:8700'
export const HUB_STORAGE_KEY = 'wardens-votingapp.hubUrl'

/** A hub the operator preset, with the trusted-wardens list they vouch for, if any. */
export interface HubPreset {
  name: string
  url: string
  trustedListUrl?: string
}

/** Everything a hub URL may come from, in order of precedence. Never the page's query string. */
export interface HubSources {
  stored?: string | null
  runtime?: { HUB_URL?: string; HUBS?: string }
  buildHubUrl?: string
  buildHubs?: string
}

const tryNormalize = (raw?: string | null) => {
  if (!raw) return undefined
  try {
    return normalizeHubUrl(raw)
  } catch {
    return undefined
  }
}

/** Parses `Name=hubUrl|trustedListUrl,...`. Entries without a valid hub URL are dropped. */
export const parseHubs = (raw?: string): HubPreset[] => {
  const hubs: HubPreset[] = []
  for (const entry of (raw ?? '').split(',')) {
    const eq = entry.indexOf('=')
    if (eq < 1) continue
    const name = entry.slice(0, eq).trim()
    const [hubUrl, trusted] = entry.slice(eq + 1).split('|')
    const url = tryNormalize(hubUrl)
    if (!name || !url || hubs.some((h) => h.url === url)) continue
    const trustedListUrl = trusted?.trim()
    hubs.push(/^https?:\/\//i.test(trustedListUrl ?? '') ? { name, url, trustedListUrl } : { name, url })
  }
  return hubs
}

/** Runtime presets win over build-time ones as a whole: the two lists are never merged. */
export const resolveHubs = (sources: HubSources): HubPreset[] => {
  const runtime = parseHubs(sources.runtime?.HUBS)
  return runtime.length > 0 ? runtime : parseHubs(sources.buildHubs)
}

/**
 * The hub in use: the reader's own setting, then the runtime config (its hub URL, else its first
 * preset), then the build-time default, then localhost. An invalid value is skipped.
 */
export const resolveHubUrl = (sources: HubSources): string =>
  tryNormalize(sources.stored) ??
  tryNormalize(sources.runtime?.HUB_URL) ??
  parseHubs(sources.runtime?.HUBS)[0]?.url ??
  tryNormalize(sources.buildHubUrl) ??
  parseHubs(sources.buildHubs)[0]?.url ??
  DEFAULT_HUB_URL

/** The configured default, ignoring the reader's setting: what "reset" goes back to. */
export const defaultHubUrl = (sources: HubSources): string => resolveHubUrl({ ...sources, stored: undefined })

export const readStoredHubUrl = (storage: Pick<Storage, 'getItem'> | undefined): string | null => {
  try {
    return storage?.getItem(HUB_STORAGE_KEY) ?? null
  } catch {
    // Storage can be disabled; the configured defaults still apply.
    return null
  }
}

/** Reads the sources from the browser. `location` is deliberately not one of them. */
export const readHubSources = (): HubSources => ({
  stored: readStoredHubUrl(typeof window === 'undefined' ? undefined : window.localStorage),
  runtime: typeof window === 'undefined' ? undefined : window.__RUNTIME_CONFIG__,
  buildHubUrl: import.meta.env.VITE_HUB_URL,
  buildHubs: import.meta.env.VITE_HUBS,
})

/** The host part of a hub URL, for compact display. */
export const hubHost = (url: string): string => {
  try {
    return new URL(url).host
  } catch {
    return url
  }
}
