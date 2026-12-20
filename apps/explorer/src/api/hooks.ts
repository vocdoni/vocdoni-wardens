import { keepPreviousData, useQueries, useQuery } from '@tanstack/react-query'
import {
  InvalidInputError,
  VerificationError,
  decodeTally,
  parseSearchQuery,
  planVerification,
  type LayoutResult,
  type MetadataDocument,
} from '@vocdoni/wardens-sdk'
import { retryQuery as retry, useHub } from '@vocdoni/wardens-ui'
import type { BallotPolicy, ElectionState, VerificationReport } from '~types/api'
import { verifierRuntime } from '~verify/runtime'

/** The explorer polls: the hub pushes nothing. Final elections are not polled. */
export const POLL_MS = 10_000

const isFinal = (state?: ElectionState) => state === 'finished' || state === 'failed'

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

/** An election's description: the checked document, none, or one that does not open. */
export type MetadataState =
  | { status: 'loading' }
  | { status: 'none' }
  | { status: 'mismatch' }
  | { status: 'ok'; doc: MetadataDocument }

const MISMATCH = 'mismatch' as const
/** Whether `err` says the description is not the one the election id binds. */
export const isMetadataMismatch = (err: unknown) => err instanceof VerificationError && err.reason === 'metadata_mismatch'

/** The description, hash-checked in WASM. One that fails the check is a state, never an error page. */
export const useMetadata = (electionId: string | undefined): MetadataState => {
  const { hubUrl, sdk } = useHub()
  const q = useQuery({
    queryKey: [hubUrl, 'metadata', electionId],
    queryFn: async ({ signal }) => {
      try {
        return await sdk.api.elections.metadata(electionId as string, { signal })
      } catch (err) {
        if (isMetadataMismatch(err)) return MISMATCH
        throw err
      }
    },
    enabled: Boolean(electionId),
    staleTime: Infinity,
    retry,
  })
  if (q.data === MISMATCH) return { status: 'mismatch' }
  if (q.data) return { status: 'ok', doc: q.data }
  // A hub that cannot be asked leaves the election unnamed, as one without a description.
  return q.isPending && q.fetchStatus !== 'idle' ? { status: 'loading' } : { status: 'none' }
}
/**
 * A lane tally read per field of the description's layout, with the sum checks, in WASM. `undefined` until decoded or
 * when it cannot be. With a check's `paramsDigest` the description must be of the params it authenticated (`mismatch`).
 */
export const useLayoutResult = (
  electionId: string,
  doc: MetadataDocument | undefined,
  tally: string[] | null | undefined,
  counted: number | null | undefined,
  paramsDigest?: string | null
): { result?: LayoutResult; pending: boolean; failed: boolean; mismatch: boolean } => {
  const enabled = Boolean(doc) && Array.isArray(tally) && typeof counted === 'number'
  const q = useQuery({
    queryKey: ['layout-result', electionId, doc?.paramsHex, tally, counted, paramsDigest ?? null],
    queryFn: () =>
      decodeTally(doc as MetadataDocument, tally as string[], counted as number, {
        runtime: verifierRuntime(),
        paramsDigest: paramsDigest ?? undefined,
      }),
    enabled,
    staleTime: Infinity,
    retry: false,
  })
  const mismatch = enabled && q.error instanceof VerificationError && q.error.reason === 'params_mismatch'
  return { result: enabled ? q.data : undefined, pending: enabled && q.isPending, failed: enabled && q.isError, mismatch }
}
/** Ballots per time bucket; `null` on a hub without the route, and the chart is then left out. */
export const useActivity = (electionId: string, live: boolean) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'activity', electionId],
    queryFn: ({ signal }) => sdk.api.elections.activity(electionId, { buckets: 24 }, { signal }),
    refetchInterval: (query) => (live && !query.state.error ? POLL_MS * 3 : false),
    retry,
  })
}
/** How many batch certificates are read to count a warden's signatures: one request each. */
export const SIGNER_SAMPLE = 8
/** Who signed each of the latest batches, newest first. */
export const useLatestSigners = (electionId: string, batchCount: number, enabled: boolean) => {
  const { hubUrl, sdk } = useHub()
  const numbers = Array.from({ length: Math.min(batchCount, SIGNER_SAMPLE) }, (_, i) => batchCount - 1 - i)
  return useQueries({
    queries: numbers.map((batchNo) => ({
      queryKey: [hubUrl, 'batch', electionId, batchNo],
      queryFn: ({ signal }: { signal: AbortSignal }) => sdk.api.elections.batch(electionId, batchNo, { signal }),
      enabled,
      staleTime: Infinity,
      retry,
    })),
    combine: (results) => ({
      sampled: numbers.length,
      ready: results.every((r) => r.data !== undefined),
      signers: results.map((r) => r.data?.signerIndices ?? []),
    }),
  })
}
/** One warden; `null` on a hub without the route. */
export const useWarden = (wardenId: string | undefined) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'warden', wardenId],
    queryFn: ({ signal }) => sdk.api.wardens.get(wardenId as string, { signal }),
    enabled: Boolean(wardenId),
    refetchInterval: POLL_MS,
    retry,
  })
}
/** The elections whose committee holds a warden. A hub without the filter answers an error. */
export const useWardenElections = (wardenId: string, page: number, limit: number, enabled: boolean) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'warden-elections', wardenId, page, limit],
    queryFn: ({ signal }) => sdk.api.elections.list({ page, limit, warden: wardenId }, { signal }),
    enabled,
    placeholderData: keepPreviousData,
    retry: false,
  })
}
/** What a warden did in one election, as the hub reports it. */
export interface WardenPart {
  state: ElectionState
  published: boolean
  abstained: boolean
}
/** A warden's part in each of a few elections: two requests per election, so keep the list short. */
export const useWardenParts = (electionIds: string[], wardenId: string) => {
  const { hubUrl, sdk } = useHub()
  return useQueries({
    queries: electionIds.map((electionId) => ({
      queryKey: [hubUrl, 'warden-part', electionId, wardenId],
      queryFn: async ({ signal }: { signal: AbortSignal }): Promise<WardenPart> => {
        const [detail, result] = await Promise.all([
          sdk.api.elections.get(electionId, { signal }),
          sdk.api.elections.result(electionId, { signal }),
        ])
        const index = detail.committee.find((m) => m.wardenId === wardenId)?.index
        return {
          state: detail.state,
          published: result.partials.some((p) => p.index === index),
          abstained: result.abstains.some((a) => a.index === index),
        }
      },
      staleTime: POLL_MS,
      retry,
    })),
  })
}
/** A warden's latest finished elections, newest first, and whether its piece of each result is published. */
export interface WardenWork {
  /** `undefined` while loading; `null` on a hub that cannot list a warden's elections. */
  elections?: { electionId: string; title: string | null; published: boolean; finishedAt?: number }[] | null
}
/** How many finished elections are read for a warden's recent work: two requests each, shared between wardens. */
export const WORK_SAMPLE = 3
/** What a warden did lately, as the hub reports it. Uses the keys of `useElection` and `useResult`. */
export const useWardenWork = (wardenId: string, enabled = true): WardenWork => {
  const { hubUrl, sdk } = useHub()
  const list = useQuery({
    queryKey: [hubUrl, 'warden-finished', wardenId],
    queryFn: ({ signal }) => sdk.api.elections.list({ page: 0, limit: WORK_SAMPLE, state: 'finished', warden: wardenId }, { signal }),
    enabled,
    staleTime: POLL_MS,
    retry: false,
  })
  const found = list.data?.elections ?? []
  const details = useQueries({
    queries: found.map((e) => ({
      queryKey: [hubUrl, 'election', e.electionId],
      queryFn: ({ signal }: { signal: AbortSignal }) => sdk.api.elections.get(e.electionId, { signal }),
      staleTime: POLL_MS,
      retry,
    })),
  })
  const results = useQueries({
    queries: found.map((e) => ({
      queryKey: [hubUrl, 'result', e.electionId],
      queryFn: ({ signal }: { signal: AbortSignal }) => sdk.api.elections.result(e.electionId, { signal }),
      staleTime: POLL_MS,
      retry,
    })),
  })
  if (list.isError) return { elections: null }
  if (!list.data || details.some((d) => !d.data) || results.some((r) => !r.data)) return {}
  return {
    elections: found.map((e, i) => {
      const index = details[i].data?.committee.find((m) => m.wardenId === wardenId)?.index
      return {
        electionId: e.electionId,
        title: e.title ?? null,
        published: index !== undefined && Boolean(results[i].data?.partials.some((p) => p.index === index)),
        finishedAt: details[i].data?.timeline?.find((s) => s.step === 'finished')?.at,
      }
    }),
  }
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

/** An election's ballot policy as the hub serves it, decoded in WASM; `null` when it serves none. */
export const usePolicy = (electionId: string, enabled = true) => {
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

/** A tally as the ballot's fields: the published tally is in packed lanes until decoded. */
export type FieldTally =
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
 * Decodes an election's lane tally into its ballot fields, in WASM, with the hub's policy.
 * `paramsDigest` is a report's: the policy must then be of the params the check read.
 */
export const useFieldTally = (electionId: string, lanes: string[] | null | undefined, paramsDigest?: string | null): FieldTally => {
  const { hubUrl, sdk } = useHub()
  const q = useQuery({
    queryKey: [hubUrl, 'field-tally', electionId, lanes, paramsDigest ?? null],
    queryFn: async ({ signal }) => {
      await sdk.init()
      return sdk.verifier.decodeTally(electionId, lanes as string[], { paramsDigest: paramsDigest ?? undefined, signal })
    },
    enabled: Boolean(electionId) && Array.isArray(lanes),
    staleTime: Infinity,
    retry,
  })
  if (q.isError) return { status: 'unavailable', reason: undecoded(q.error) }
  if (q.data === undefined) return { status: 'loading' }
  if (q.data === null) return { status: 'unavailable', reason: 'this hub serves no ballot policy for the election' }
  return { status: 'decoded', ...q.data }
}

/** A report's tally as ballot fields: only a tally the check proved, with the policy of the params it read. */
export const useReportFields = (report: VerificationReport | undefined): FieldTally =>
  useFieldTally(report?.electionId ?? '', report?.verdict === 'verified' ? report.tally : null, report?.paramsDigest)
