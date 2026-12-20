import { useQuery } from '@tanstack/react-query'
import { decodeTally, GateClient, type MetadataDocument } from '@vocdoni/wardens-sdk'
import { retryQuery as retry, useHub } from '@vocdoni/wardens-ui'
import { loadDescription } from '~api/description'
import type { ElectionState } from '~types/api'

/** The app polls: the hub pushes nothing. Final elections are not polled. */
export const POLL_MS = 5_000

const isFinal = (state?: ElectionState) => state === 'finished' || state === 'failed'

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

/** The checked description. It is written once, so it is refetched only while there is none. */
export const useDescription = (electionId: string | undefined) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'description', electionId],
    queryFn: ({ signal }) => loadDescription(sdk.api.elections, electionId as string, signal),
    enabled: Boolean(electionId),
    staleTime: Infinity,
    refetchInterval: (query) => (query.state.data?.status === 'none' ? POLL_MS * 2 : false),
    retry,
  })
}

/**
 * The tally read per option of the document's layout; `counted` is the number of ballots it is made of. With a check's
 * `paramsDigest` the document must be of the params it authenticated, else `VerificationError` `params_mismatch`.
 */
export const useDecodedTally = (
  doc: MetadataDocument | undefined,
  tally: readonly string[] | null | undefined,
  counted: number | undefined,
  paramsDigest?: string | null
) =>
  useQuery({
    queryKey: ['decoded', doc?.paramsHex, tally, counted, paramsDigest ?? null],
    queryFn: () => decodeTally(doc as MetadataDocument, tally as string[], counted as number, { paramsDigest: paramsDigest ?? undefined }),
    enabled: Boolean(doc && tally && counted !== undefined),
    staleTime: Infinity,
    retry: false,
  })

/**
 * The published tally unpacked with the hub's own policy, for an election without a usable
 * description: one number per ballot field, on the hub's word. `null` when it cannot be read.
 */
export const useFieldTally = (electionId: string, tally: readonly string[] | null | undefined, enabled: boolean) => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'field-tally', electionId, tally],
    queryFn: async ({ signal }) => {
      await sdk.init()
      const decoded = await sdk.verifier.decodeTally(electionId, tally as string[], { signal })
      return decoded ? decoded.fields.map(String) : null
    },
    enabled: enabled && Boolean(tally),
    staleTime: Infinity,
    retry: false,
  })
}

/** The gate's `/config`: `null` when it did not answer, `undefined` while loading or without a gate. */
export const useGateConfig = (gateUrl: string | undefined, enabled = true) => {
  const q = useQuery({
    queryKey: ['gate-config', gateUrl],
    queryFn: ({ signal }) => new GateClient({ url: gateUrl as string }).config(signal),
    enabled: Boolean(gateUrl) && enabled,
    staleTime: 60_000,
    retry: 1,
  })
  return q.isError ? null : q.data
}
