import { useCallback, useEffect, useRef, useState } from 'react'
import { IDLE, visibleRun, type RunKey, type RunState } from '~verify/run'
import type { VerificationProgress, VerificationReport } from '~types/api'

export type Runner = (
  signal: AbortSignal,
  onProgress: (progress: VerificationProgress) => void
) => Promise<VerificationReport>

/**
 * Holds one verifier run and shows it only for the question it answered. `current` are the keys
 * the page could ask about now; when none matches, a running check is cancelled and its result,
 * if any, is dropped.
 */
export const useVerification = (current: RunKey[]) => {
  const [state, setState] = useState<RunState>(IDLE)
  const abort = useRef<AbortController>()
  const visible = visibleRun(state, current)
  const stale = state.status !== 'idle' && visible.status === 'idle'

  useEffect(() => {
    if (!stale) return
    abort.current?.abort()
    setState(IDLE)
  }, [stale])

  useEffect(() => () => abort.current?.abort(), [])

  const start = useCallback((key: RunKey, run: Runner) => {
    abort.current?.abort()
    const controller = new AbortController()
    abort.current = controller
    setState({ status: 'running', key, progress: null })
    const mine = (s: RunState) => s.status === 'running' && s.key === key
    run(controller.signal, (progress) => setState((s) => (mine(s) ? { status: 'running', key, progress } : s))).then(
      (report) => setState((s) => (mine(s) ? { status: 'done', key, report } : s)),
      (err: unknown) =>
        setState((s) => (mine(s) ? { status: 'error', key, message: err instanceof Error ? err.message : String(err) } : s))
    )
  }, [])

  const cancel = useCallback(() => abort.current?.abort(), [])
  const reset = useCallback(() => {
    abort.current?.abort()
    setState(IDLE)
  }, [])

  return { state: visible, start, cancel, reset }
}
