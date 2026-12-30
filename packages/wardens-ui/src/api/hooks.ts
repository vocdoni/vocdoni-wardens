import { useQuery } from '@tanstack/react-query'
import { ExplorerApiError, InvalidInputError, VerificationError } from '@vocdoni/wardens-sdk'
import { useHub } from '../contexts/HubContext'

// A 4xx is the hub's answer, not a transient failure; the SDK already retried busy answers.
export const retryQuery = (count: number, err: unknown) =>
  !(err instanceof ExplorerApiError || err instanceof InvalidInputError || err instanceof VerificationError) && count < 1

export const useInfo = () => {
  const { app, hubUrl, sdk } = useHub()
  return useQuery({
    queryKey: [hubUrl, 'info'],
    queryFn: ({ signal }) => sdk.api.info({ signal }),
    refetchInterval: app.pollMs,
    retry: retryQuery,
  })
}
