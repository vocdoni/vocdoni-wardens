import { normalizeHubUrl } from '@vocdoni/wardens-sdk'

export const HUB_REFUSED = 'This link names a hub this site does not use'

export type HubParam =
  /** No `?hub=`, or the hub already in use. */
  | { status: 'current' }
  /** A configured hub other than the one in use: switch to it. */
  | { status: 'switch'; url: string }
  | { status: 'refused' }

/** Reads `?hub=<url>` of a link: only a hub of the configured list is accepted. */
export const readHubParam = (search: string, configured: readonly string[], current: string): HubParam => {
  const raw = new URLSearchParams(search).get('hub')
  if (raw === null) return { status: 'current' }
  let url: string
  try {
    url = normalizeHubUrl(raw)
  } catch {
    return { status: 'refused' }
  }
  if (!configured.includes(url)) return { status: 'refused' }
  return url === current ? { status: 'current' } : { status: 'switch', url }
}

/** The query a link carries so it opens on `hubUrl`: empty for the site's default hub. */
export const hubQuery = (hubUrl: string, defaultHub: string) =>
  hubUrl === defaultHub ? '' : `?hub=${encodeURIComponent(hubUrl)}`
