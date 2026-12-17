import { ChakraProvider } from '@chakra-ui/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import type { ReactNode } from 'react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { TrustSummary } from '../components/hub/TrustListEditor'
import { defaultHubUrl, readHubSources } from '../config/hubs'
import { saveTrust, withUserList } from '../config/trustStore'
import { HubProvider, useHub } from './HubContext'
import { system } from '../theme'
import { TEST_APP, TEST_KEYS } from '../test/app'

const describe_ = vi.hoisted(() => vi.fn())
vi.mock('@vocdoni/wardens-sdk', async (original) => ({
  ...(await original<typeof import('@vocdoni/wardens-sdk')>()),
  describeTrustedWardens: describe_,
}))

const LIST = `${'aa'.repeat(32)} warden-a\n`

const Status = () => <span data-testid='status'>{useHub().trust.resolved.status}</span>

const mount = (children: ReactNode) =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <HubProvider app={TEST_APP}>
        <ChakraProvider value={system}>{children}</ChakraProvider>
      </HubProvider>
    </QueryClientProvider>
  )

describe('the trust anchor fingerprint', () => {
  beforeEach(() => {
    describe_.mockReset().mockResolvedValue({ count: 1, sha256: 'cd'.repeat(32) })
    vi.stubGlobal('fetch', () => Promise.reject(new TypeError('Failed to fetch')))
    const hub = defaultHubUrl(readHubSources(TEST_KEYS.hub))
    saveTrust(window.localStorage, TEST_KEYS.trust, withUserList({}, hub, LIST, 'paste'))
  })
  afterEach(() => vi.unstubAllGlobals())

  it('loads no WASM for a page that shows no trust summary', async () => {
    mount(<Status />)
    await new Promise((resolve) => setTimeout(resolve, 50))
    expect(describe_).not.toHaveBeenCalled()
    expect(screen.getByTestId('status').textContent).toBe('loading')
  })

  it('reads the list in WASM once a trust summary is shown', async () => {
    mount(
      <>
        <Status />
        <TrustSummary />
      </>
    )
    await waitFor(() => expect(screen.getByTestId('status').textContent).toBe('ready'))
    expect(describe_).toHaveBeenCalledTimes(1)
    expect(describe_.mock.calls[0][0]).toBe(LIST)
    expect(screen.getByTestId('trust-sha256').textContent).toBe('cd'.repeat(32))
  })
})
