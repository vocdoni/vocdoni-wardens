import { QueryClient } from '@tanstack/react-query'
import { UiProviders } from '@vocdoni/wardens-ui'
import { APP } from '~config/app'
import { Router } from '~router'
import { ElectionsProvider } from '~store/ElectionsContext'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 2_000,
      retry: 1,
      refetchOnWindowFocus: false,
    },
  },
})

export const AppProviders = () => (
  <UiProviders app={APP} queryClient={queryClient}>
    <ElectionsProvider>
      <Router />
    </ElectionsProvider>
  </UiProviders>
)
