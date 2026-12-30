import { ChakraProvider } from '@chakra-ui/react'
import { QueryClientProvider, type QueryClient } from '@tanstack/react-query'
import type { WardensRuntime } from '@vocdoni/wardens-sdk'
import type { ReactNode } from 'react'
import type { AppConfig } from '../app'
import { HubProvider } from '../contexts/HubContext'
import { ColorModeProvider, system } from '../theme'
import { Toaster } from './ui/toaster'

// `full` carries Fraunces' SOFT/WONK axes, which the heading recipe uses.
import '@fontsource-variable/fraunces/full.css'
import '@fontsource-variable/hanken-grotesk/index.css'
import '@fontsource-variable/jetbrains-mono/index.css'

interface UiProvidersProps {
  app: AppConfig
  queryClient: QueryClient
  /** Passed to `HubProvider`. */
  runtime?: WardensRuntime
  children: ReactNode
}

/** The query client, hub, color mode and theme every page needs, and the toaster. */
export const UiProviders = ({ app, queryClient, runtime, children }: UiProvidersProps) => (
  <QueryClientProvider client={queryClient}>
    <HubProvider app={app} runtime={runtime}>
      <ColorModeProvider>
        <ChakraProvider value={system}>
          {children}
          <Toaster />
        </ChakraProvider>
      </ColorModeProvider>
    </HubProvider>
  </QueryClientProvider>
)
