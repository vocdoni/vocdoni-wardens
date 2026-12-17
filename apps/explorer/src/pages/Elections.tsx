import { Button, Flex, Grid } from '@chakra-ui/react'
import { useMemo } from 'react'
import { ELECTION_STATES, stateCount } from '@vocdoni/wardens-sdk'
import { useElections, useInfo } from '~api/hooks'
import { ElectionsTable } from '~components/election/ElectionsTable'
import { EmptyState } from '~components/shared/EmptyState'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { PaginationControls } from '~components/shared/PaginationControls'
import { stateLabel } from '~components/shared/Tags'
import { useUrlListState } from '~hooks/useUrlListState'
import type { ElectionState } from '~types/api'

const DEFAULTS = { page: '0', state: '' }
const isState = (value: string): value is ElectionState => (ELECTION_STATES as readonly string[]).includes(value)

const ElectionsPage = () => {
  // Page and filter live in the URL, so Back from an election restores this exact view.
  const { state: url, setState, num } = useUrlListState(DEFAULTS)
  const filter = isState(url.state) ? url.state : undefined
  const page = Math.max(0, Math.trunc(num('page')))
  const q = useElections(page, 20, filter)
  const info = useInfo()
  const counts = info.data
  const total = useMemo(
    () => (counts ? ELECTION_STATES.reduce((sum, s) => sum + stateCount(counts, s), 0) : undefined),
    [counts]
  )

  const chip = (value: ElectionState | '', label: string, n?: number) => (
    <Button
      key={value || 'all'}
      size='xs'
      variant={(filter ?? '') === value ? 'solid' : 'outline'}
      aria-pressed={(filter ?? '') === value}
      onClick={() => setState({ state: value, page: '0' })}
    >
      {label}
      {typeof n === 'number' ? ` · ${n}` : ''}
    </Button>
  )

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title='Elections'
        subtitle='Every election this hub has run, newest first. Open one to see its log and result, and to verify it.'
      />

      <Flex gap={2} wrap='wrap' role='group' aria-label='Filter by state'>
        {chip('', 'All', total)}
        {ELECTION_STATES.map((s) => chip(s, stateLabel(s), counts && stateCount(counts, s)))}
      </Flex>

      <PageSection title={filter ? `${stateLabel(filter)} elections` : 'All elections'} right={<HubReported />}>
        {q.isError ? (
          <QueryError error={q.error} onRetry={() => void q.refetch()} />
        ) : q.data?.elections.length === 0 ? (
          <EmptyState
            title={filter ? `No election is in “${stateLabel(filter)}”` : 'No elections yet'}
            hint={filter ? 'Pick another state, or show all.' : 'This hub has not run an election.'}
          />
        ) : (
          <>
            <ElectionsTable elections={q.data?.elections} loading={q.isLoading} rows={10} />
            {q.data && (
              <PaginationControls
                page={q.data.pagination.currentPage}
                totalPages={q.data.pagination.lastPage + 1}
                onChange={(next) => setState({ page: String(next) })}
              />
            )}
          </>
        )}
      </PageSection>
    </Grid>
  )
}

export default ElectionsPage
