import { useEffect, useRef, useState } from 'react'
import { seedFromFragment } from '~store/voter'

const linkKey = (electionId: string) => `wardens-votingapp.link.${electionId}`

/** The voter key of a personal link, for the election it was opened on. */
export interface LinkSeed {
  electionId: string
  seed?: string
  /** The address had a fragment that is not a key. */
  malformed: boolean
}

/**
 * Reads the key from the fragment and drops it from the address bar; the tab's session storage
 * keeps it per election, so a reload does not lose it. Any fragment replaces the kept key.
 */
export const takeLinkSeed = (electionId: string): LinkSeed => {
  const hash = window.location.hash
  const fresh = hash.length > 1
  let seed = seedFromFragment(hash)
  try {
    const session = window.sessionStorage
    if (seed) session.setItem(linkKey(electionId), seed)
    else if (fresh) session.removeItem(linkKey(electionId))
    else seed = seedFromFragment(session.getItem(linkKey(electionId)) ?? '')
  } catch {
    // Without session storage the key lives for this page view only.
  }
  if (fresh) window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)
  return { electionId, seed, malformed: fresh && !seed }
}

/** The link key of the voter page. `hash` is the router's fragment, which follows in-app navigation. */
export const useLinkSeed = (electionId: string, hash: string): LinkSeed => {
  const [link, setLink] = useState(() => takeLinkSeed(electionId))
  const held = useRef(electionId)
  useEffect(() => {
    // A second link opened in this tab changes the fragment or the election without a reload.
    const take = () => {
      if (window.location.hash.length <= 1 && held.current === electionId) return
      held.current = electionId
      setLink(takeLinkSeed(electionId))
    }
    take()
    // The fragment dropped above is unknown to the router, so the same link opened again changes no `hash`.
    window.addEventListener('hashchange', take)
    return () => window.removeEventListener('hashchange', take)
  }, [hash, electionId])
  // Never the key of another election, even for the render before the effect.
  return link.electionId === electionId ? link : { electionId, malformed: false }
}
