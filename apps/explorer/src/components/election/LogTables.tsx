import { Table, Tag, Text } from '@chakra-ui/react'
import { useState } from 'react'
import { Link as RouterLink } from 'react-router'
import { Link } from '@chakra-ui/react'
import { useBatches, useComplaints, useExclusions } from '~api/hooks'
import { EmptyState } from '~components/shared/EmptyState'
import { HashDisplay } from '~components/shared/HashDisplay'
import { TableRowsSkeleton } from '~components/shared/LoadingSkeleton'
import { QueryError } from '~components/shared/Notice'
import { PaginationControls } from '~components/shared/PaginationControls'
import type { ElectionDetail } from '~types/api'

const wardenName = (election: ElectionDetail, index: number) =>
  election.committee[index]?.displayName || `warden ${index}`

/** The election's log: one row per batch, each a link to its ballots. */
export const BatchesTable = ({ election }: { election: ElectionDetail }) => {
  const [page, setPage] = useState(0)
  const q = useBatches(election.electionId, page)
  if (q.isError) return <QueryError error={q.error} onRetry={() => void q.refetch()} />
  if (q.data?.batches.length === 0) {
    return <EmptyState py={6} title='No batches yet' hint='Ballots enter the log in batches once voting is open.' />
  }
  return (
    <>
      <Table.ScrollArea>
        <Table.Root size='md' variant='outline' aria-label='Batches'>
          <Table.Header>
            <Table.Row>
              <Table.ColumnHeader>Batch</Table.ColumnHeader>
              <Table.ColumnHeader textAlign='end'>Ballots</Table.ColumnHeader>
              <Table.ColumnHeader textAlign='end'>Signers</Table.ColumnHeader>
              <Table.ColumnHeader>Log head</Table.ColumnHeader>
              <Table.ColumnHeader display={{ base: 'none', md: 'table-cell' }}>Batch digest</Table.ColumnHeader>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {!q.data ? (
              <TableRowsSkeleton rows={4} columns={4} />
            ) : (
              q.data.batches.map((b) => (
                <Table.Row key={b.batchNo}>
                  <Table.Cell>
                    <Link asChild variant='plain' fontWeight='bold'>
                      <RouterLink to={`/elections/${election.electionId}/batches/${b.batchNo}`}>Batch {b.batchNo}</RouterLink>
                    </Link>
                  </Table.Cell>
                  <Table.Cell textAlign='end' fontVariantNumeric='tabular-nums'>
                    {b.k}
                  </Table.Cell>
                  <Table.Cell textAlign='end' fontVariantNumeric='tabular-nums'>
                    {b.signerCount} of {election.nu}
                  </Table.Cell>
                  <Table.Cell>
                    <HashDisplay value={b.logHead} copyLabel='Log head' />
                  </Table.Cell>
                  <Table.Cell display={{ base: 'none', md: 'table-cell' }}>
                    <HashDisplay value={b.dB} copyLabel='Batch digest' />
                  </Table.Cell>
                </Table.Row>
              ))
            )}
          </Table.Body>
        </Table.Root>
      </Table.ScrollArea>
      {q.data && q.data.pagination.lastPage > 0 && (
        <PaginationControls page={page} totalPages={q.data.pagination.lastPage + 1} onChange={setPage} />
      )}
    </>
  )
}

/** Digests of the packages left out of the count. */
export const ExclusionsTable = ({ election }: { election: ElectionDetail }) => {
  const [page, setPage] = useState(0)
  const q = useExclusions(election.electionId, page)
  if (q.isError) return <QueryError error={q.error} onRetry={() => void q.refetch()} />
  if (q.data?.exclusions.length === 0) {
    return <EmptyState py={6} title='No exclusions' hint='No logged ballot was left out of the count.' />
  }
  return (
    <>
      <Table.ScrollArea>
        <Table.Root size='md' variant='outline' aria-label='Excluded ballots'>
          <Table.Header>
            <Table.Row>
              <Table.ColumnHeader>Excluded package</Table.ColumnHeader>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {!q.data ? (
              <TableRowsSkeleton rows={2} columns={1} />
            ) : (
              q.data.exclusions.map(({ pkgDigest: digest }) => (
                <Table.Row key={digest}>
                  <Table.Cell>
                    <HashDisplay
                      value={digest}
                      full
                      to={`/elections/${election.electionId}/ballots/${digest}`}
                      copyLabel='Package digest'
                    />
                  </Table.Cell>
                </Table.Row>
              ))
            )}
          </Table.Body>
        </Table.Root>
      </Table.ScrollArea>
      {q.data && q.data.pagination.lastPage > 0 && (
        <PaginationControls page={page} totalPages={q.data.pagination.lastPage + 1} onChange={setPage} />
      )}
      <Text fontSize='xs' color='fg.muted' mt={3}>
        {election.verified
          ? 'In a verified election every exclusion needs a complaint proof from a warden.'
          : 'In a stock election exclusions are trusted by design: a warden’s report is enough, and a verifier checks only that the set is the union of signed reports.'}
      </Text>
    </>
  )
}

const KINDS: Record<string, string> = {
  seed: 'Bad seed ciphertext',
  malformed: 'Malformed opening',
}

/** Wardens' complaints about logged packages. The proofs themselves are never served. */
export const ComplaintsTable = ({ election }: { election: ElectionDetail }) => {
  const [page, setPage] = useState(0)
  const q = useComplaints(election.electionId, page)
  if (q.isError) return <QueryError error={q.error} onRetry={() => void q.refetch()} />
  if (q.data?.complaints.length === 0) {
    return <EmptyState py={6} title='No complaints' hint='No warden complained about a logged ballot.' />
  }
  return (
    <>
      <Table.ScrollArea>
        <Table.Root size='md' variant='outline' aria-label='Complaints'>
          <Table.Header>
            <Table.Row>
              <Table.ColumnHeader>Package</Table.ColumnHeader>
              <Table.ColumnHeader>Warden</Table.ColumnHeader>
              <Table.ColumnHeader>Kind</Table.ColumnHeader>
              <Table.ColumnHeader>Package status</Table.ColumnHeader>
              <Table.ColumnHeader display={{ base: 'none', md: 'table-cell' }}>Proof digest</Table.ColumnHeader>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            {!q.data ? (
              <TableRowsSkeleton rows={2} columns={4} />
            ) : (
              q.data.complaints.map((c) => (
                <Table.Row key={`${c.index}-${c.pkgDigest}`}>
                  <Table.Cell>
                    <HashDisplay
                      value={c.pkgDigest}
                      to={`/elections/${election.electionId}/ballots/${c.pkgDigest}`}
                      copyLabel='Package digest'
                    />
                  </Table.Cell>
                  <Table.Cell whiteSpace='nowrap'>{wardenName(election, c.index)}</Table.Cell>
                  <Table.Cell>{KINDS[c.kind] ?? c.kind}</Table.Cell>
                  <Table.Cell>
                    <Tag.Root colorPalette={c.packageStatus === 'excluded' ? 'red' : 'gray'}>
                      <Tag.Label>{c.packageStatus === 'excluded' ? 'Excluded' : 'Logged'}</Tag.Label>
                    </Tag.Root>
                  </Table.Cell>
                  <Table.Cell display={{ base: 'none', md: 'table-cell' }}>
                    <HashDisplay value={c.proofDigest} copyLabel='Proof digest' />
                  </Table.Cell>
                </Table.Row>
              ))
            )}
          </Table.Body>
        </Table.Root>
      </Table.ScrollArea>
      {q.data && q.data.pagination.lastPage > 0 && (
        <PaginationControls page={page} totalPages={q.data.pagination.lastPage + 1} onChange={setPage} />
      )}
      <Text fontSize='xs' color='fg.muted' mt={3}>
        Only complaints about logged packages are listed, with the digest of each proof. The proofs hold a warden’s
        ciphertext and are never served.
      </Text>
    </>
  )
}
