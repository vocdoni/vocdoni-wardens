import { cleanup } from '@testing-library/react'
import { afterEach } from 'vitest'

// Chakra and next-themes ask for matchMedia, which the test DOM may lack.
if (!window.matchMedia) {
  window.matchMedia = (query: string) =>
    ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => undefined,
      removeListener: () => undefined,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
      dispatchEvent: () => false,
    }) as MediaQueryList
}

afterEach(() => {
  cleanup()
  window.localStorage.clear()
})
