export const DEFAULT_EXPLORER_URL = 'http://localhost:8080'

/** Where the explorer URL may come from, in order of precedence. */
export interface ExplorerSources {
  runtime?: { EXPLORER_URL?: string }
  build?: string
}

const tryUrl = (raw?: string) => {
  if (!raw?.trim()) return undefined
  try {
    const url = new URL(raw.trim())
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined
    return url.toString().replace(/\/$/, '')
  } catch {
    return undefined
  }
}

/** The explorer this app links to: the runtime config, then the build-time value, then localhost. */
export const resolveExplorerUrl = (sources: ExplorerSources): string =>
  tryUrl(sources.runtime?.EXPLORER_URL) ?? tryUrl(sources.build) ?? DEFAULT_EXPLORER_URL

export const readExplorerUrl = (): string =>
  resolveExplorerUrl({
    runtime: typeof window === 'undefined' ? undefined : window.__RUNTIME_CONFIG__,
    build: import.meta.env.VITE_EXPLORER_URL,
  })

/** The explorer's routes (apps/explorer/src/router). The receipt page takes its ids in the fragment. */
export const explorerLinks = (explorerUrl: string) => ({
  home: explorerUrl,
  election: (electionId: string) => `${explorerUrl}/elections/${electionId}`,
  ballot: (electionId: string, pkgDigest: string) => `${explorerUrl}/elections/${electionId}/ballots/${pkgDigest}`,
  receipt: (electionId: string, pkgDigest: string) => `${explorerUrl}/verify#${electionId}/${pkgDigest}`,
})
