import { useHub } from '@vocdoni/wardens-ui'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useVerificationPlan } from '~api/hooks'
import type { ElectionDetail, VerificationPlan } from '~types/api'
import type { RunKey } from '~verify/run'
import { useVerification } from '~verify/useVerification'

/** The largest download a check starts without being asked: a finished election this small is checked as its page opens. */
export const AUTO_CHECK_MAX_BYTES = 4 * 1024 * 1024

/** Whether a plan is small enough to run unasked. An unknown size is not. */
export const autoCheckable = (plan: Pick<VerificationPlan, 'allowed' | 'estimatedBytes'> | undefined): boolean =>
  plan?.allowed === true && plan.estimatedBytes !== null && plan.estimatedBytes <= AUTO_CHECK_MAX_BYTES

/**
 * The whole-election check of the election page. It lives on the page, above the tabs, so the
 * result block and the check panel read the same run and a tab change does not drop it. With
 * `auto`, a small finished election is checked once without being asked.
 */
export const useElectionCheck = (election: Pick<ElectionDetail, 'electionId' | 'verified' | 'state'> | undefined, auto = true) => {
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
  const [startedBy, setStartedBy] = useState<'reader' | 'page'>('reader')
  const begin = (by: 'reader' | 'page') => {
    if (!key) return
    setStartedBy(by)
    // The SDK holds the selected list; without one it checks against the hub's own wardens only when asked to.
    const selfConsistency = key.trustSource === 'hub'
    start(key, async (signal, onProgress) => {
      await sdk.init()
      return sdk.verifyElection(electionId, { checkBallotProofs, onProgress, signal, selfConsistency })
    })
  }
  const run = () => begin('reader')

  // Only a finished election has totals to check. Proofs are slow, so they stay the reader's choice.
  const finished = election?.state === 'finished'
  const small = auto && finished && !checkBallotProofs && autoCheckable(plan.data)
  const question = key && small ? JSON.stringify(key) : undefined
  // Once per question: a cancelled or repeated check is the reader's, never started again here.
  const asked = useRef<string>()
  const latest = useRef(begin)
  latest.current = begin
  useEffect(() => {
    if (!question || asked.current === question || state.status !== 'idle') return
    asked.current = question
    latest.current('page')
  }, [question, state.status])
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
    /** The run on the page was started by the page itself, not by a press of the button. */
    automatic: state.status !== 'idle' && startedBy === 'page',
    /** A finished election whose check is left to the reader because of its size. */
    tooLargeForAuto: auto && finished && !checkBallotProofs && plan.data?.allowed === true && !autoCheckable(plan.data),
  }
}

export type ElectionCheck = ReturnType<typeof useElectionCheck>
