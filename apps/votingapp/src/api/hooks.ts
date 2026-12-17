import { useQuery } from '@tanstack/react-query'
import { ExplorerApiError, InvalidInputError, VerificationError } from '@vocdoni/wardens-sdk'
import { useHub } from '~contexts/HubContext'
import type { ElectionState } from '~types/api'

/** The app polls: the hub pushes nothing. Final elections are not polled. */
export const POLL_MS = 5_000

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

/** The hub's registry, to say how many wardens a committee can have. */
export const useWardens = () => {
  const { hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'wardens'],
    queryFn: ({ signal }) => sdk.api.wardens.list({ page: 0, limit: 100 }, { signal }),
    refetchInterval: POLL_MS,
    retry,
  })
}
