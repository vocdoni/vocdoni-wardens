import { keepPreviousData, useQuery } from '@tanstack/react-query'
import {
  ExplorerApiError,
  InvalidInputError,
  VerificationError,
  parseSearchQuery,
  planVerification,
} from '@vocdoni/wardens-sdk'
import { useHub } from '~contexts/HubContext'
import type { BallotPolicy, ElectionState, VerificationReport } from '~types/api'

/** The explorer polls: the hub pushes nothing. Final elections are not polled. */
export const POLL_MS = 10_000

const isFinal = (state?: ElectionState) => state === 'finished' || state === 'failed'

// A 4xx is the hub's answer, not a transient failure; the SDK already retried busy answers.
const retry = (count: number, err: unknown) =>
  !(err instanceof ExplorerApiError || err instanceof InvalidInputError || err instanceof VerificationError) && count < 1

export const useInfo = () => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'info'],
    queryFn: ({ signal }) => sdk.api.info({ signal }),
    refetchInterval: POLL_MS,
    retry,
  })
}

export const useElections = (page: number, limit: number, state?: ElectionState) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'elections', page, limit, state ?? 'all'],
    queryFn: ({ signal }) => sdk.api.elections.list({ page, limit, state }, { signal }),
    placeholderData: keepPreviousData,
    refetchInterval: POLL_MS,
    retry,
  })
}

export const useElection = (electionId: string | undefined) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'election', electionId],
    queryFn: ({ signal }) => sdk.api.elections.get(electionId as string, { signal }),
    enabled: Boolean(electionId),
    refetchInterval: (query) => (isFinal(query.state.data?.state) || query.state.error ? false : POLL_MS),
    retry,
  })
}

export const useResult = (electionId: string | undefined, enabled = true) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'result', electionId],
    queryFn: ({ signal }) => sdk.api.elections.result(electionId as string, { signal }),
    enabled: Boolean(electionId) && enabled,
    refetchInterval: (query) => (isFinal(query.state.data?.state) || query.state.error ? false : POLL_MS),
    retry,
  })
}

export const useBatches = (electionId: string, page: number, limit = 20) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'batches', electionId, page, limit],
    queryFn: ({ signal }) => sdk.api.elections.batches(electionId, { page, limit }, { signal }),
    placeholderData: keepPreviousData,
    retry,
  })
}

export const useBatch = (electionId: string, batchNo: number) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'batch', electionId, batchNo],
    queryFn: ({ signal }) => sdk.api.elections.batch(electionId, batchNo, { signal }),
    enabled: Number.isInteger(batchNo) && batchNo >= 0,
    retry,
  })
}

export const useBatchBallots = (electionId: string, batchNo: number, page: number, limit = 20) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'batch-ballots', electionId, batchNo, page, limit],
    queryFn: ({ signal }) => sdk.api.elections.batchBallots(electionId, batchNo, { page, limit }, { signal }),
    enabled: Number.isInteger(batchNo) && batchNo >= 0,
    placeholderData: keepPreviousData,
    retry,
  })
}

export const useBallot = (electionId: string | undefined, pkgDigest: string | undefined) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'ballot', electionId, pkgDigest],
    queryFn: ({ signal }) => sdk.api.elections.ballot(electionId as string, pkgDigest as string, { signal }),
    enabled: Boolean(electionId && pkgDigest),
    retry,
  })
}

export const useExclusions = (electionId: string, page: number, enabled = true) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'exclusions', electionId, page],
    queryFn: ({ signal }) => sdk.api.elections.exclusions(electionId, { page }, { signal }),
    enabled,
    placeholderData: keepPreviousData,
    retry,
  })
}

export const useComplaints = (electionId: string, page: number, enabled = true) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'complaints', electionId, page],
    queryFn: ({ signal }) => sdk.api.elections.complaints(electionId, { page }, { signal }),
    enabled,
    placeholderData: keepPreviousData,
    retry,
  })
}

export const useWardens = (page = 0, limit = 100) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'wardens', page, limit],
    queryFn: ({ signal }) => sdk.api.wardens.list({ page, limit }, { signal }),
    refetchInterval: POLL_MS,
    retry,
  })
}

/** Search for a query the hub accepts; anything else is not sent. */
export const useSearch = (query: string) => {
  const { hubUrl, sdk } = useHub()
  const q = parseSearchQuery(query)
  return useQuery({
    queryKey: [hubUrl, 'search', q],
    queryFn: ({ signal }) => sdk.api.search(q as string, { signal }),
    enabled: q !== null,
    retry,
  })
}

/** What a whole-election check would download, and whether it is within the browser's limit. */
export const useVerificationPlan = (electionId: string, checkBallotProofs: boolean, enabled: boolean) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'plan', electionId, checkBallotProofs],
    queryFn: ({ signal }) => planVerification(sdk.api, hubUrl, electionId, { checkBallotProofs, signal }),
    enabled,
    staleTime: POLL_MS,
    retry,
  })
}

/** A verified election's policy as the hub serves it, decoded in WASM; `null` when it serves none. */
export const usePolicy = (electionId: string, enabled: boolean) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'policy', electionId],
    queryFn: async ({ signal }) => {
      await sdk.init()
      return sdk.verifier.describePolicy(electionId, { signal })
    },
    enabled,
    staleTime: Infinity,
    retry,
  })
}

/** A tally as the ballot's fields. A verified election's tally is in packed lanes until decoded. */
export type FieldTally =
  /** A stock election: the tally is per field already. */
  | { status: 'plain' }
  | { status: 'loading' }
  | { status: 'decoded'; fields: string[]; policy: BallotPolicy; authenticated: boolean }
  /** No policy, or one that does not decode: only the lanes can be shown. */
  | { status: 'unavailable'; reason: string }

const undecoded = (err: unknown): string =>
  err instanceof VerificationError && err.reason === 'policy_mismatch'
    ? 'the policy this hub serves is not of the parameters the check authenticated'
    : err instanceof VerificationError || err instanceof InvalidInputError
      ? 'the policy this hub serves does not decode this tally'
      : 'the ballot policy could not be read from this hub'

/**
 * Decodes a verified election's lane tally into its ballot fields, in WASM, with the hub's
 * policy. `paramsDigest` is a report's: the policy must then be of the params the check read.
 */
export const useFieldTally = (
  electionId: string,
  lanes: string[] | null | undefined,
  verified: boolean,
  paramsDigest?: string | null
): FieldTally => {
  const { hubUrl, sdk } = useHub()
  const q = useQuery({
    queryKey: [hubUrl, 'field-tally', electionId, lanes, paramsDigest ?? null],
    queryFn: async ({ signal }) => {
      await sdk.init()
      return sdk.verifier.decodeTally(electionId, lanes as string[], { paramsDigest: paramsDigest ?? undefined, signal })
    },
    enabled: verified && Array.isArray(lanes),
    staleTime: Infinity,
    retry,
  })
  if (!verified) return { status: 'plain' }
  if (q.isError) return { status: 'unavailable', reason: undecoded(q.error) }
  if (q.data === undefined) return { status: 'loading' }
  if (q.data === null) return { status: 'unavailable', reason: 'this hub serves no ballot policy for the election' }
  return { status: 'decoded', ...q.data }
}

/** A report's tally as ballot fields: only a tally the check proved, with the policy of the params it read. */
export const useReportFields = (report: VerificationReport | undefined): FieldTally =>
  useFieldTally(
    report?.electionId ?? '',
    report?.verdict === 'verified' ? report.tally : null,
    report?.verifiedElection === true,
    report?.paramsDigest
  )
