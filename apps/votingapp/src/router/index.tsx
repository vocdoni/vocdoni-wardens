import { Suspense, lazy, type ReactNode } from 'react'
import { createBrowserRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { Skeleton, Stack } from '@chakra-ui/react'
import { RouteError } from '@vocdoni/wardens-ui'
import { AppLayout } from '~components/layout/AppLayout'

const Home = lazy(() => import('~pages/Home'))
const NewElection = lazy(() => import('~pages/NewElection'))
const Election = lazy(() => import('~pages/Election'))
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
    // A page that throws is replaced inside the layout (pathless route), keeping the hub menu.
    children: [
      {
        errorElement: <RouteError homeLabel='My elections' />,
        children: [
          { index: true, element: page(<Home />) },
          { path: 'new', element: page(<NewElection />) },
          { path: 'elections/:electionId', element: page(<Election />) },
          { path: '*', element: page(<NotFound />) },
        ],
      },
    ],
  },
])

export const Router = () => <RouterProvider router={router} />
