import { ChakraProvider } from '@chakra-ui/react'
import { render } from '@testing-library/react'
import { system } from '@vocdoni/wardens-ui'
import type { ReactElement } from 'react'

/** Renders with the theme only: for components that read no hub and no router. */
export const renderUi = (ui: ReactElement) => render(<ChakraProvider value={system}>{ui}</ChakraProvider>)
