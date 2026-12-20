import { useQuery } from '@tanstack/react-query'
import { planVerification } from '@vocdoni/wardens-sdk'
import { retryQuery as retry, useHub } from '@vocdoni/wardens-ui'
import { useState } from 'react'
import { checkOutcome, checksProofs, checkStart, sizeText, type CheckOutcome } from '~lib/check'
import { useAnchor } from '~sdk/useAnchor'

/** Where the page's own check of a finished vote stands. */
export type ResultCheck =
  /** The size or the trusted list is still being read. */
  | { status: 'waiting' }
  | { status: 'ask'; size: string; run: () => void }
  | { status: 'too-large' }
  | { status: 'running' }
  | { status: 'error'; message: string; retry: () => void }
  | { status: 'done'; outcome: CheckOutcome; retry: () => void }

/**
 * Runs the SDK's whole-election check on a finished vote: by itself when the download is small,
 * on a click when it is not, with every ballot proof up to the SDK's browser limit. Without a
 * trusted list the hub is checked against itself only.
 */
export const useResultCheck = (electionId: string, published: readonly string[] | undefined): ResultCheck | undefined => {
  const { hubUrl, sdk, trust } = useHub()
  // Asks for the list's fingerprint, which is what makes the anchor ready.
  useAnchor()
  const { resolved } = trust
  const anchor = resolved.status === 'ready' ? resolved.sha256 : resolved.status === 'none' ? 'hub' : undefined
  const enabled = published !== undefined
  const [asked, setAsked] = useState(false)

  const plan = useQuery({
    queryKey: [hubUrl, 'check-plan', electionId],
    queryFn: ({ signal }) => planVerification(sdk.api, hubUrl, electionId, { signal }),
    enabled,
    staleTime: Infinity,
    retry,
  })
  const start = plan.data ? checkStart(plan.data) : undefined
  const run = useQuery({
    // The anchor is part of the question: a result under another list is another answer.
    queryKey: [hubUrl, 'check', electionId, anchor, plan.data?.ballotCount],
    queryFn: async ({ signal }) => {
      await sdk.init()
      const checkBallotProofs = checksProofs(plan.data?.ballotCount ?? Infinity)
      return sdk.verifyElection(electionId, { signal, selfConsistency: anchor === 'hub', checkBallotProofs })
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
  if (run.data && !run.isFetching) return { status: 'done', outcome: checkOutcome(run.data, published), retry: again }
  if (run.isFetching) return { status: 'running' }
  if (start === 'ask' && !asked && anchor !== undefined) return { status: 'ask', size: sizeText(plan.data?.estimatedBytes ?? null), run: () => setAsked(true) }
  return { status: 'waiting' }
}
