import { useQuery } from '@tanstack/react-query'
import { isNoBallotPolicy, planVerification } from '@vocdoni/wardens-sdk'
import { retryQuery as retry, useHub } from '@vocdoni/wardens-ui'
import { useState } from 'react'
import { checkOutcome, checksProofs, checkStart, proofBytes, proofsUnasked, sizeText, type CheckOutcome } from '~lib/check'
import { useAnchor } from '~sdk/useAnchor'

/** Where the page's own check of a finished vote stands. */
export type ResultCheck =
  /** The size or the trusted list is still being read. */
  | { status: 'waiting' }
  | { status: 'ask'; size: string; run: () => void }
  | { status: 'too-large' }
  | { status: 'running' }
  | { status: 'error'; message: string; retry: () => void }
  /** `proofs`: the ballot proofs were skipped for their size and can be checked on a click. */
  | { status: 'done'; outcome: CheckOutcome; retry: () => void; proofs?: { size: string; run: () => void } }

/**
 * Runs the SDK's whole-election check on a finished vote: by itself when the download is small,
 * on a click when it is not. The ballot proofs, up to the SDK's browser limit, are checked unasked
 * only when they fit the same budget. Without a trusted list the hub is checked against itself only.
 */
export const useResultCheck = (electionId: string, published: readonly string[] | undefined): ResultCheck | undefined => {
  const { hubUrl, sdk, trust } = useHub()
  // Asks for the list's fingerprint, which is what makes the anchor ready.
  useAnchor()
  const { resolved } = trust
  const anchor = resolved.status === 'ready' ? resolved.sha256 : resolved.status === 'none' ? 'hub' : undefined
  const enabled = published !== undefined
  const [asked, setAsked] = useState(false)
  const [proofsAsked, setProofsAsked] = useState(false)

  const plan = useQuery({
    queryKey: [hubUrl, 'check-plan', electionId],
    queryFn: ({ signal }) => planVerification(sdk.api, hubUrl, electionId, { signal }),
    enabled,
    staleTime: Infinity,
    retry,
  })
  const start = plan.data ? checkStart(plan.data) : undefined
  const ballots = plan.data?.ballotCount ?? Infinity
  const checkBallotProofs = checksProofs(ballots) && (proofsAsked || (plan.data !== undefined && proofsUnasked(plan.data)))
  const run = useQuery({
    // The anchor is part of the question: a result under another list is another answer.
    queryKey: [hubUrl, 'check', electionId, anchor, plan.data?.ballotCount, checkBallotProofs],
    queryFn: async ({ signal }) => {
      await sdk.init()
      const selfConsistency = anchor === 'hub'
      const first = await sdk.verifyElection(electionId, { signal, selfConsistency, checkBallotProofs })
      if (!checkBallotProofs || !isNoBallotPolicy(first)) return { report: first, noPolicy: false }
      // No policy served (an election from before policies): the count can still be checked.
      const count = await sdk.verifyElection(electionId, { signal, selfConsistency, checkBallotProofs: false })
      const warnings = [...count.warnings, ...(first.error ? [first.error] : [])]
      return { report: { ...count, warnings }, noPolicy: true }
    },
    enabled: enabled && anchor !== undefined && (start === 'auto' || (start === 'ask' && asked)),
    staleTime: Infinity,
    retry: false,
  })

  if (!enabled) return undefined
  const again = () => void (plan.isError ? plan.refetch() : run.refetch())
  if (resolved.status === 'error') return { status: 'error', message: resolved.message, retry: again }
  if (plan.isError) return { status: 'error', message: 'The size of the check could not be read.', retry: again }
  if (start === 'too-large') return { status: 'too-large' }
  if (run.isError) return { status: 'error', message: run.error instanceof Error ? run.error.message : String(run.error), retry: again }
  if (run.data && !run.isFetching) {
    const outcome = checkOutcome(run.data.report, published)
    const skipped = (outcome.kind === 'checked' || outcome.kind === 'self') && !outcome.proofs && checksProofs(ballots) && !run.data.noPolicy
    const proofs = skipped ? { size: sizeText(proofBytes(ballots)), run: () => setProofsAsked(true) } : undefined
    return { status: 'done', outcome, retry: again, ...(proofs ? { proofs } : {}) }
  }
  if (run.isFetching) return { status: 'running' }
  if (start === 'ask' && !asked && anchor !== undefined) return { status: 'ask', size: sizeText(plan.data?.estimatedBytes ?? null), run: () => setAsked(true) }
  return { status: 'waiting' }
}
