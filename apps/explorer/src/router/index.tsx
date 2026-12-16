import { Suspense, lazy, type ReactNode } from 'react'
import { createBrowserRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { Skeleton, Stack } from '@chakra-ui/react'
import { AppLayout } from '~components/layout/AppLayout'

const Dashboard = lazy(() => import('~pages/Dashboard'))
const Wardens = lazy(() => import('~pages/Wardens'))
const Search = lazy(() => import('~pages/Search'))
const NotFound = lazy(() => import('~pages/NotFound'))

const PageFallback = () => (
  <Stack gap={4} aria-busy='true' aria-label='Loading page'>
    <Skeleton height='36px' width='40%' />
    <Skeleton height='160px' />
  </Stack>
)

const page = (node: ReactNode) => <Suspense fallback={<PageFallback />}>{node}</Suspense>

/** Built once at module scope: a data router owns the history stack. */
const router = createBrowserRouter([
  {
    path: '/',
    element: <AppLayout />,
    children: [
      { index: true, element: page(<Dashboard />) },
      { path: 'wardens', element: page(<Wardens />) },
      { path: 'search', element: page(<Search />) },
      { path: '*', element: page(<NotFound />) },
    ],
  },
])

export const Router = () => <RouterProvider router={router} />
