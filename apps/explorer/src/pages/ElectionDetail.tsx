import { Box, Grid, SimpleGrid, Skeleton, Stack, Table, Tabs } from '@chakra-ui/react'
import { isId } from '@vocdoni/wardens-sdk'
import { useParams } from 'react-router'
import { describeError } from '~api/errors'
import { useElection } from '~api/hooks'
import { Lifecycle } from '~components/election/Lifecycle'
import { BatchesTable, ComplaintsTable, ExclusionsTable } from '~components/election/LogTables'
import { ParamsPanel } from '~components/election/ParamsPanel'
import { ResultPanel } from '~components/election/ResultPanel'
import { ElectionBreadcrumb, ElectionMissing } from '~components/election/ElectionChrome'
import { HashDisplay } from '~components/shared/HashDisplay'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { StatTile } from '~components/shared/StatTile'
import { ElectionStateTag, ModeTag } from '~components/shared/Tags'
import { VerifyPanel } from '~components/verify/VerifyPanel'
import { useHub } from '~contexts/HubContext'
import { count } from '~utils/format'

const ElectionDetailPage = () => {
  const { electionId = '' } = useParams()
  const { hubUrl } = useHub()
  const valid = isId(electionId)
  const q = useElection(valid ? electionId : undefined)
  const election = q.data

  if (!valid) return <ElectionMissing reason='An election id is 64 hexadecimal characters.' />
  if (q.isError) {
    return describeError(q.error, hubUrl).notFound ? (
      <ElectionMissing reason='The hub does not know this id. It may belong to another hub: check the hub menu in the header.' />
    ) : (
      <QueryError error={q.error} onRetry={() => void q.refetch()} />
    )
  }
  if (!election) {
    return (
      <Stack gap={4} aria-busy='true' aria-label='Loading election'>
        <Skeleton height='40px' width='50%' />
        <Skeleton height='120px' />
        <Skeleton height='260px' />
      </Stack>
    )
  }

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        breadcrumb={<ElectionBreadcrumb />}
        title='Election'
        badges={
          <>
            <ElectionStateTag state={election.state} failure={election.failure} />
            <ModeTag verified={election.verified} />
          </>
        }
        subtitle={<HashDisplay value={election.electionId} full copyLabel='Election id' fontSize='sm' />}
        actions={<HubReported />}
      />

      <PageSection title='Lifecycle'>
        <Lifecycle state={election.state} failure={election.failure} />
      </PageSection>

      <SimpleGrid columns={{ base: 2, md: 3, xl: 6 }} gap={3} aria-label='Election figures'>
        <StatTile label='Ballots logged' value={count(election.ballotCount)} />
        <StatTile label='Voters' value={count(election.voterCount)} help='A voter may vote again; the latest ballot counts' />
        <StatTile label='Batches' value={count(election.batchCount)} />
        <StatTile label='Excluded' value={count(election.excludedCount)} />
        <StatTile label='Quarantined' value={count(election.quarantinedCount)} help='Held back, not in the log' />
        <StatTile label='Complaints' value={count(election.complaintCount)} />
      </SimpleGrid>

      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 1fr) minmax(0, 1fr)' }} alignItems='start'>
        <ResultPanel election={election} />
        <VerifyPanel election={election} />
      </Grid>

      <ParamsPanel election={election} />

      <PageSection title='Committee' subtitle='The wardens the organizer named for this election.' right={<HubReported />}>
        <Table.ScrollArea>
          <Table.Root size='md' variant='outline' aria-label='Committee'>
            <Table.Header>
              <Table.Row>
                <Table.ColumnHeader w='64px'>#</Table.ColumnHeader>
                <Table.ColumnHeader>Warden</Table.ColumnHeader>
                <Table.ColumnHeader>Warden id</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {election.committee.map((w, i) => (
                <Table.Row key={w.wardenId}>
                  <Table.Cell color='fg.muted'>{i}</Table.Cell>
                  <Table.Cell fontWeight='bold'>{w.displayName || 'unnamed warden'}</Table.Cell>
                  <Table.Cell>
                    <HashDisplay value={w.wardenId} copyLabel='Warden id' left={12} right={8} />
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table.Root>
        </Table.ScrollArea>
      </PageSection>

      <PageSection title='Log' subtitle='Ballots enter the log in batches, each acknowledged by a quorum of wardens.' right={<HubReported />}>
        <Tabs.Root defaultValue='batches' lazyMount>
          <Tabs.List mb={4}>
            <Tabs.Trigger value='batches'>Batches · {count(election.batchCount)}</Tabs.Trigger>
            <Tabs.Trigger value='exclusions'>Exclusions · {count(election.excludedCount)}</Tabs.Trigger>
            <Tabs.Trigger value='complaints'>Complaints · {count(election.complaintCount)}</Tabs.Trigger>
          </Tabs.List>
          <Box>
            <Tabs.Content value='batches' p={0}>
              <BatchesTable election={election} />
            </Tabs.Content>
            <Tabs.Content value='exclusions' p={0}>
              <ExclusionsTable election={election} />
            </Tabs.Content>
            <Tabs.Content value='complaints' p={0}>
              <ComplaintsTable election={election} />
            </Tabs.Content>
          </Box>
        </Tabs.Root>
      </PageSection>
    </Grid>
  )
}

export default ElectionDetailPage
