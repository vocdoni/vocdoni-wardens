import { QueryClient } from '@tanstack/react-query'
import { UiProviders } from '@vocdoni/wardens-ui'
import { APP } from '~config/app'
import { Router } from '~router'
import { verifierRuntime } from '~verify/runtime'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
})

export const AppProviders = () => (
  <UiProviders app={APP} queryClient={queryClient} runtime={verifierRuntime()}>
    <Router />
  </UiProviders>
)
