import { useCallback, useMemo, useRef } from 'react'
import { useLocation, useNavigate, useSearchParams } from 'react-router'

/** The shape both the defaults and the resolved state take: every list-state
 *  value is stored as a string, since that is what a URL can carry. */
export type UrlListState<K extends string> = Record<K, string>

export interface UrlListStateApi<K extends string> {
  /** Current value of every key — the URL value when present, else the default. */
  state: UrlListState<K>
  /** Merge a partial update into the URL. Values equal to their default are
   *  removed so the address bar stays clean, and the entry is always replaced
   *  so filter edits never pile up in the history stack. */
  setState: (patch: Partial<UrlListState<K>>) => void
  /** Numeric read of a key, falling back to the default (and to 0 if that is
   *  not a number either) so a hand-edited `?page=abc` cannot break the list. */
  num: (key: K) => number
}

const toNumber = (value: string, fallback: string): number => {
  const parsed = Number(value)
  if (Number.isFinite(parsed)) return parsed
  const parsedFallback = Number(fallback)
  return Number.isFinite(parsedFallback) ? parsedFallback : 0
}

/**
 * List state (page, filters) kept in the URL search params, so Back from a detail page restores
 * the same view. Updates use `replace`, so filter edits never pile up in the history stack.
 */
export const useUrlListState = <K extends string>(defaults: UrlListState<K>): UrlListStateApi<K> => {
  const [searchParams] = useSearchParams()
  const { hash } = useLocation()
  const navigate = useNavigate()

  const state = useMemo(() => {
    const resolved = {} as UrlListState<K>
    for (const key of Object.keys(defaults) as K[]) {
      resolved[key] = searchParams.get(key) ?? defaults[key]
    }
    return resolved
  }, [searchParams, defaults])

  // Read at call time, not captured: `setState` has to keep a stable identity
  // because the debounced filter effects list it as a dependency, and a URL that
  // changed on every keystroke would otherwise restart their timers.
  const latest = useRef({ searchParams, hash })
  latest.current = { searchParams, hash }

  // `setSearchParams` navigates to a bare `?…` and drops the fragment, which the receipt page
  // keeps its ids in, so the fragment is carried across by hand.
  const setState = useCallback(
    (patch: Partial<UrlListState<K>>) => {
      const next = new URLSearchParams(latest.current.searchParams)
      for (const [key, value] of Object.entries(patch) as [K, string | undefined][]) {
        if (value === undefined) continue
        if (value === defaults[key]) next.delete(key)
        else next.set(key, value)
      }
      const search = next.toString()
      navigate({ search: search ? `?${search}` : '', hash: latest.current.hash }, { replace: true })
    },
    [navigate, defaults]
  )

  const num = useCallback((key: K) => toNumber(state[key], defaults[key]), [state, defaults])

  return { state, setState, num }
}
