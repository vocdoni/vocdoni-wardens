import { ChakraProvider } from '@chakra-ui/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { Toaster } from '~components/ui/toaster'
import { HubProvider } from '~contexts/HubContext'
import { Router } from '~router'
import { ElectionsProvider } from '~store/ElectionsContext'
import { ColorModeProvider, system } from '~theme'

// `full` carries Fraunces' SOFT/WONK axes, which the heading recipe uses.
import '@fontsource-variable/fraunces/full.css'
import '@fontsource-variable/hanken-grotesk/index.css'
import '@fontsource-variable/jetbrains-mono/index.css'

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
  <QueryClientProvider client={queryClient}>
    <HubProvider>
      <ElectionsProvider>
        <ColorModeProvider>
          <ChakraProvider value={system}>
            <Router />
            <Toaster />
          </ChakraProvider>
        </ColorModeProvider>
      </ElectionsProvider>
    </HubProvider>
  </QueryClientProvider>
)
