import { Suspense, lazy, type ReactNode } from 'react'
import { createBrowserRouter, Navigate, useParams } from 'react-router'
import { RouterProvider } from 'react-router/dom'
import { Skeleton, Stack } from '@chakra-ui/react'
import { RouteError } from '@vocdoni/wardens-ui'
import { AppLayout } from '~components/layout/AppLayout'

const Home = lazy(() => import('~pages/Home'))
const NewElection = lazy(() => import('~pages/NewElection'))
const Manage = lazy(() => import('~pages/Manage'))
const Vote = lazy(() => import('~pages/Vote'))
const GroupVote = lazy(() => import('~pages/GroupVote'))
const NotFound = lazy(() => import('~pages/NotFound'))

const PageFallback = () => (
  <Stack gap={4} aria-busy='true' aria-label='Loading page'>
    <Skeleton height='36px' width='40%' />
    <Skeleton height='160px' />
  </Stack>
)

const page = (node: ReactNode) => <Suspense fallback={<PageFallback />}>{node}</Suspense>

// The organizer page's earlier address, kept for links already handed out.
const OldElection = () => <Navigate to={`/manage/${useParams().electionId ?? ''}`} replace />

/** Built once at module scope: a data router owns the history stack. */
const router = createBrowserRouter([
  // The voter page has a frame of its own: a voter needs no navigation and no hub menu.
  { path: '/vote/:electionId', element: page(<Vote />), errorElement: <RouteError homeLabel='Home' /> },
  // A group link: the voter's shard, found from the pinned manifest, then the page above.
  {
    path: '/vote/g/:groupId/:manifestDigest',
    element: page(<GroupVote />),
    errorElement: <RouteError homeLabel='Home' />,
  },
  {
    path: '/',
    element: <AppLayout />,
    // A page that throws is replaced inside the layout (pathless route), keeping the hub menu.
    children: [
      {
        errorElement: <RouteError homeLabel='My votes' />,
        children: [
          { index: true, element: page(<Home />) },
          { path: 'new', element: page(<NewElection />) },
          { path: 'manage/:electionId', element: page(<Manage />) },
          { path: 'elections/:electionId', element: <OldElection /> },
          { path: '*', element: page(<NotFound />) },
        ],
      },
    ],
  },
])

export const Router = () => <RouterProvider router={router} />
