import { Button, Flex, Grid, Skeleton, Table, Text } from '@chakra-ui/react'
import { isId } from '@vocdoni/wardens-sdk'
import { useState } from 'react'
import { Link as RouterLink, useParams } from 'react-router'
import { describeError } from '~api/errors'
import { useBatch, useBatchBallots, useElection } from '~api/hooks'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { EmptyState } from '~components/shared/EmptyState'
import { HashDisplay } from '~components/shared/HashDisplay'
import { TableRowsSkeleton } from '~components/shared/LoadingSkeleton'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { PaginationControls } from '~components/shared/PaginationControls'
import { BallotFlags } from '~components/shared/Tags'
import { useHub } from '~contexts/HubContext'
import { ElectionBreadcrumb, ElectionMissing } from '~components/election/ElectionChrome'
import { memberName } from '~components/election/committee'
import { bytes, utc } from '~utils/format'

/** A link to a neighbouring batch, or a disabled button at either end of the log. */
const StepLink = ({ to, children }: { to?: string; children: string }) =>
  to ? (
    <Button asChild size='xs' variant='outline'>
      <RouterLink to={to}>{children}</RouterLink>
    </Button>
  ) : (
    <Button size='xs' variant='outline' disabled>
      {children}
    </Button>
  )

const BatchDetailPage = () => {
  const { electionId = '', batchNo: rawBatch = '' } = useParams()
  const { hubUrl } = useHub()
  const [page, setPage] = useState(0)
  const valid = isId(electionId) && /^(0|[1-9][0-9]{0,9})$/.test(rawBatch)
  const batchNo = valid ? Number(rawBatch) : -1
  const election = useElection(valid ? electionId : undefined)
  const batch = useBatch(electionId, batchNo)
  const ballots = useBatchBallots(electionId, batchNo, page)

  if (!valid) return <ElectionMissing reason='This address does not name a batch of an election.' />
  if (batch.isError) {
    return describeError(batch.error, hubUrl).notFound ? (
      <EmptyState title='No such batch' hint={`${describeError(batch.error, hubUrl).detail}. The log may be shorter than this number.`}>
        <Button asChild size='sm' variant='outline'>
          <RouterLink to={`/elections/${electionId}`}>Back to the election</RouterLink>
        </Button>
      </EmptyState>
    ) : (
      <QueryError error={batch.error} onRetry={() => void batch.refetch()} />
    )
  }

  const b = batch.data
  const committee = election.data?.committee
  const last = election.data ? election.data.batchCount - 1 : undefined

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        breadcrumb={<ElectionBreadcrumb electionId={electionId} tail={`Batch ${batchNo}`} />}
        title={`Batch ${batchNo}`}
        subtitle='One entry of the election’s log: a set of ballots and the wardens who acknowledged holding them.'
        actions={
          <Flex gap={2}>
            <StepLink to={batchNo > 0 ? `/elections/${electionId}/batches/${batchNo - 1}` : undefined}>Previous</StepLink>
            <StepLink to={last === undefined || batchNo < last ? `/elections/${electionId}/batches/${batchNo + 1}` : undefined}>
              Next
            </StepLink>
          </Flex>
        }
      />

      <PageSection title='Certificate' right={<HubReported />}>
        {!b ? (
          <Skeleton height='96px' />
        ) : (
          <DetailGrid>
            <DetailRow label='Ballots'>{b.k}</DetailRow>
            <DetailRow label='Signers'>
              {b.signerCount}
              {election.data ? ` of ${election.data.nu}` : ''}
              <Text fontSize='sm' fontWeight='normal' color='fg.muted'>
                {b.signerIndices.map((i) => memberName(committee, i)).join(', ')}
              </Text>
            </DetailRow>
            <DetailRow label='Batch digest'>
              <HashDisplay value={b.dB} copyLabel='Batch digest' left={12} right={8} />
            </DetailRow>
            <DetailRow label='Previous log head'>
              <HashDisplay value={b.prevHead} copyLabel='Previous log head' left={12} right={8} />
            </DetailRow>
            <DetailRow label='Log head'>
              <HashDisplay value={b.logHead} copyLabel='Log head' left={12} right={8} />
            </DetailRow>
          </DetailGrid>
        )}
      </PageSection>

      <PageSection title='Ballots' subtitle='In log order. A ballot’s content is never public; only its digest and header are.' right={<HubReported />}>
        {ballots.isError ? (
          <QueryError error={ballots.error} onRetry={() => void ballots.refetch()} />
        ) : (
          <>
            <Table.ScrollArea>
              <Table.Root size='md' variant='outline' aria-label='Ballots of this batch'>
                <Table.Header>
                  <Table.Row>
                    <Table.ColumnHeader w='48px'>#</Table.ColumnHeader>
                    <Table.ColumnHeader>Package digest</Table.ColumnHeader>
                    <Table.ColumnHeader display={{ base: 'none', md: 'table-cell' }}>Voter id</Table.ColumnHeader>
                    <Table.ColumnHeader display={{ base: 'none', lg: 'table-cell' }}>Cast at</Table.ColumnHeader>
                    <Table.ColumnHeader display={{ base: 'none', lg: 'table-cell' }} textAlign='end'>
                      Size
                    </Table.ColumnHeader>
                    <Table.ColumnHeader>Fate</Table.ColumnHeader>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {!ballots.data ? (
                    <TableRowsSkeleton rows={4} columns={3} />
                  ) : (
                    ballots.data.ballots.map((ballot, i) => (
                      <Table.Row key={ballot.pkgDigest} data-testid='ballot-row' data-superseded={ballot.superseded}>
                        <Table.Cell color='fg.muted'>{page * 20 + i}</Table.Cell>
                        <Table.Cell>
                          <HashDisplay
                            value={ballot.pkgDigest}
                            to={`/elections/${electionId}/ballots/${ballot.pkgDigest}`}
                            copyLabel='Package digest'
                          />
                        </Table.Cell>
                        <Table.Cell display={{ base: 'none', md: 'table-cell' }}>
                          <HashDisplay value={ballot.voterId} copyLabel='Voter id' />
                        </Table.Cell>
                        <Table.Cell display={{ base: 'none', lg: 'table-cell' }} whiteSpace='nowrap' fontSize='sm' color='fg.muted'>
                          {utc(ballot.castAt)}
                        </Table.Cell>
                        <Table.Cell display={{ base: 'none', lg: 'table-cell' }} textAlign='end' fontSize='sm' color='fg.muted'>
                          {bytes(ballot.sizeBytes)}
                        </Table.Cell>
                        <Table.Cell>
                          <Flex gap={1} wrap='wrap'>
                            <BallotFlags superseded={ballot.superseded} excluded={ballot.excluded} counted={ballot.counted} />
                          </Flex>
                        </Table.Cell>
                      </Table.Row>
                    ))
                  )}
                </Table.Body>
              </Table.Root>
            </Table.ScrollArea>
            {ballots.data && ballots.data.pagination.lastPage > 0 && (
              <PaginationControls page={page} totalPages={ballots.data.pagination.lastPage + 1} onChange={setPage} />
            )}
          </>
        )}
      </PageSection>
    </Grid>
  )
}

export default BatchDetailPage
