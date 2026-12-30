import { ChakraProvider } from '@chakra-ui/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen } from '@testing-library/react'
import { HubDecodeError } from '@vocdoni/wardens-sdk'
// From `react-router` itself: under vitest, `react-router/dom` loads another copy of its context.
import { createMemoryRouter, Outlet, RouterProvider } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { HubProvider, useHub } from '../contexts/HubContext'
import { RouteError } from './RouteError'
import { TEST_APP, TEST_KEYS } from '../test/app'
import { system } from '../theme'

const Layout = () => (
  <>
    <span data-testid='hub'>{useHub().hubUrl}</span>
    <Outlet />
  </>
)

const Broken = () => {
  throw new HubDecodeError('/explorer/v1/elections', 'elections is not a list')
}

describe('a page that throws', () => {
  beforeEach(() => {
    vi.stubGlobal('fetch', () => Promise.reject(new TypeError('Failed to fetch')))
    vi.spyOn(console, 'error').mockImplementation(() => undefined)
    window.localStorage.setItem(TEST_KEYS.hub, 'http://odd.test:8700')
  })
  afterEach(() => vi.restoreAllMocks())

  it('is replaced inside the layout, and the hub can be reset from there', async () => {
    const router = createMemoryRouter(
      [
        {
          path: '/',
          element: <Layout />,
          children: [
            { errorElement: <RouteError homeLabel='Go to dashboard' />, children: [{ index: true, element: <Broken /> }] },
          ],
        },
      ],
      { initialEntries: ['/'] }
    )
    render(
      <QueryClientProvider client={new QueryClient()}>
        <HubProvider app={TEST_APP}>
          <ChakraProvider value={system}>
            <RouterProvider router={router} />
          </ChakraProvider>
        </HubProvider>
      </QueryClientProvider>
    )
    const shown = await screen.findByTestId('route-error')
    expect(shown.textContent).toContain('HUB_DECODE')
    // The hub's own words never reach the page.
    expect(shown.textContent).not.toContain('elections is not a list')
    expect(screen.getByTestId('hub').textContent).toBe('http://odd.test:8700')
    fireEvent.click(screen.getByRole('button', { name: 'Reset hub to default' }))
    expect(screen.getByTestId('hub').textContent).not.toBe('http://odd.test:8700')
    expect(window.localStorage.getItem(TEST_KEYS.hub)).toBeNull()
  })
})
