import { normalizeHubUrl } from '@vocdoni/wardens-sdk'
import { defaultHubUrl, readHubSources, storageKeys, useHub } from '@vocdoni/wardens-ui'
import { useEffect, useMemo, useRef } from 'react'
import { useSearchParams } from 'react-router'

/** `known`: a hub this site is configured for; `refused`: any other; `undefined`: the link names none. */
export const hubParamOf = (raw: string | null, configured: string[]): { url?: string; refused: boolean } => {
  if (raw === null) return { refused: false }
  try {
    const url = normalizeHubUrl(raw)
    return configured.includes(url) ? { url, refused: false } : { refused: true }
  } catch {
    return { refused: true }
  }
}

/**
 * Follows `?hub=<url>` on the pages a shared link can open. Only a configured hub is followed: a
 * link must not be able to point the reader at a hub of its author's choosing.
 */
export const useHubParam = (): { refused: boolean; switching: boolean } => {
  const [params] = useSearchParams()
  const { app, hubs, hubUrl, setHubUrl } = useHub()
  const configured = useMemo(
    () => [...hubs.map((h) => h.url), defaultHubUrl(readHubSources(storageKeys(app.storagePrefix).hub))],
    [hubs, app.storagePrefix]
  )
  const { url, refused } = hubParamOf(params.get('hub'), configured)
  // Once per link: the reader may still pick another hub from the menu afterwards.
  const followed = useRef<string>()
  const switching = url !== undefined && url !== hubUrl && followed.current !== url
  useEffect(() => {
    if (!url || followed.current === url) return
    followed.current = url
    if (url !== hubUrl) setHubUrl(url)
  }, [url, hubUrl, setHubUrl])
  return { refused, switching }
}
