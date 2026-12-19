import { Suspense, lazy, type ReactNode } from 'react'
import { createBrowserRouter } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { Skeleton, Stack } from '@chakra-ui/react'
import { RouteError } from '@vocdoni/wardens-ui'
import { AppLayout } from '~components/layout/AppLayout'

const Dashboard = lazy(() => import('~pages/Dashboard'))
const Elections = lazy(() => import('~pages/Elections'))
const ElectionDetail = lazy(() => import('~pages/ElectionDetail'))
const BatchDetail = lazy(() => import('~pages/BatchDetail'))
const BallotDetail = lazy(() => import('~pages/BallotDetail'))
const VerifyReceipt = lazy(() => import('~pages/VerifyReceipt'))
const Wardens = lazy(() => import('~pages/Wardens'))
const WardenDetail = lazy(() => import('~pages/WardenDetail'))
const HowItWorks = lazy(() => import('~pages/HowItWorks'))
const GroupDetail = lazy(() => import('~pages/GroupDetail'))
const Search = lazy(() => import('~pages/Search'))
const NotFound = lazy(() => import('~pages/NotFound'))

const PageFallback = () => (
  <Stack gap={4} aria-busy='true' aria-label='Loading page'>
    <Skeleton height='36px' width='40%' />
    <Skeleton height='160px' />
  </Stack>
)

const page = (node: ReactNode) => <Suspense fallback={<PageFallback />}>{node}</Suspense>

/**
 * Built once at module scope: a data router owns the history stack. The verify page takes its
 * code from the fragment (`/verify#<code>`), which browsers do not send to the server that hosts
 * the explorer.
 */
const router = createBrowserRouter([
  {
    path: '/',
    element: <AppLayout />,
    // A page that throws is replaced inside the layout (pathless route), keeping the hub menu.
    children: [
      {
        errorElement: <RouteError homeLabel='Go to dashboard' />,
        children: [
          { index: true, element: page(<Dashboard />) },
          { path: 'elections', element: page(<Elections />) },
          { path: 'elections/:electionId', element: page(<ElectionDetail />) },
          { path: 'elections/:electionId/batches/:batchNo', element: page(<BatchDetail />) },
          { path: 'elections/:electionId/ballots/:pkgDigest', element: page(<BallotDetail />) },
          { path: 'verify', element: page(<VerifyReceipt />) },
          { path: 'groups/:groupId', element: page(<GroupDetail />) },
          { path: 'wardens', element: page(<Wardens />) },
          { path: 'wardens/:wardenId', element: page(<WardenDetail />) },
          { path: 'how-it-works', element: page(<HowItWorks />) },
          { path: 'search', element: page(<Search />) },
          { path: '*', element: page(<NotFound />) },
        ],
      },
    ],
  },
])

export const Router = () => <RouterProvider router={router} />
