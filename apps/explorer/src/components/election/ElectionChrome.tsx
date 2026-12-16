import { Link, Text } from '@chakra-ui/react'
import { Link as RouterLink } from 'react-router'
import { EmptyState } from '~components/shared/EmptyState'

export const ElectionBreadcrumb = ({ electionId, tail }: { electionId?: string; tail?: string }) => (
  <Text fontSize='sm' color='fg.muted' as='nav' aria-label='Breadcrumb'>
    <Link asChild variant='plain'>
      <RouterLink to='/elections'>Elections</RouterLink>
    </Link>
    {electionId && tail && (
      <>
        {' / '}
        <Link asChild variant='plain'>
          <RouterLink to={`/elections/${electionId}`}>Election {electionId.slice(0, 8)}…</RouterLink>
        </Link>
      </>
    )}
    {tail && ` / ${tail}`}
  </Text>
)

/** A missing election, or an id the hub would refuse, on the page that asked for it. */
export const ElectionMissing = ({ reason }: { reason: string }) => (
  <EmptyState title='No such election on this hub' hint={reason}>
    <Link asChild variant='plain'>
      <RouterLink to='/elections'>Browse elections</RouterLink>
    </Link>
  </EmptyState>
)
