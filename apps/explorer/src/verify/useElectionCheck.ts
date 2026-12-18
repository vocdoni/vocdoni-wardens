import { useHub } from '@vocdoni/wardens-ui'
import { useMemo, useState } from 'react'
import { useVerificationPlan } from '~api/hooks'
import type { ElectionDetail } from '~types/api'
import type { RunKey } from '~verify/run'
import { useVerification } from '~verify/useVerification'

/**
 * The whole-election check of the election page. It lives on the page, above the tabs, so the
 * result block and the check panel read the same run and a tab change does not drop it.
 */
export const useElectionCheck = (election: Pick<ElectionDetail, 'electionId' | 'verified'> | undefined) => {
  const { hubUrl, sdk, trust } = useHub()
  const { resolved } = trust
  const [wantProofs, setWantProofs] = useState(false)
  const electionId = election?.electionId ?? ''
  const checkBallotProofs = wantProofs && election?.verified === true
  // The question the page asks now: with the selected list, or, without one, against the hub.
  const key = useMemo((): RunKey | undefined => {
    if (!electionId) return undefined
    const base = { hubUrl, electionId, checkBallotProofs, kind: 'full' as const, receipt: null }
    if (resolved.status === 'ready') return { ...base, trustSource: resolved.source, trustListSha256: resolved.sha256 }
    return resolved.status === 'none' ? { ...base, trustSource: 'hub', trustListSha256: null } : undefined
  }, [hubUrl, electionId, checkBallotProofs, resolved])
  const { state, start, cancel } = useVerification(useMemo(() => (key ? [key] : []), [key]))
  const plan = useVerificationPlan(electionId, checkBallotProofs, Boolean(electionId))
  const run = () => {
    if (!key) return
    // The SDK holds the selected list; without one it checks against the hub's own wardens only when asked to.
    const selfConsistency = key.trustSource === 'hub'
    start(key, async (signal, onProgress) => {
      await sdk.init()
      return sdk.verifyElection(electionId, { checkBallotProofs, onProgress, signal, selfConsistency })
    })
  }
  return {
    state,
    run,
    cancel,
    plan: plan.data,
    checkBallotProofs,
    setWantProofs,
    canRun: Boolean(key),
    /** No trusted list: only the hub against its own warden list can be checked. */
    selfCheck: resolved.status === 'none',
    listError: resolved.status === 'error',
    report: state.status === 'done' ? state.report : undefined,
  }
}

export type ElectionCheck = ReturnType<typeof useElectionCheck>
