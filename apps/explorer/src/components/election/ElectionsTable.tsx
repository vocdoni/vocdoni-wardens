import { Link, Table, Text } from '@chakra-ui/react'
import { count, ElectionStateTag, ModeTag, RelativeTime } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import { Link as RouterLink } from 'react-router'
import { TableRowsSkeleton } from '~components/shared/LoadingSkeleton'
import { ElectionTell } from '~components/election/ElectionTell'
import { electionName, sameTitleIds } from '~election/present'
import type { ElectionSummary } from '~types/api'

interface Props {
  elections?: ElectionSummary[]
  loading?: boolean
  rows?: number
  /** One more cell per election, under the heading `extra.label`. */
  extra?: { label: string; cell: (election: ElectionSummary) => ReactNode }
}

const VOTING: ElectionSummary['state'][] = ['key_ceremony', 'ready']
const wide = { base: 'none', lg: 'table-cell' } as const
const medium = { base: 'none', md: 'table-cell' } as const

/**
 * The election list. A title here is the hub's reading of the description, shown as given: only
 * the election's own page checks it against the election id. Titles repeat, so each row is dated.
 */
export const ElectionsTable = ({ elections, loading, rows = 8, extra }: Props) => {
  const twins = sameTitleIds(elections ?? [])
  return (
    <Table.ScrollArea>
      <Table.Root size='md' variant='outline' aria-label='Elections'>
        <Table.Header>
          <Table.Row>
            <Table.ColumnHeader>Election</Table.ColumnHeader>
            <Table.ColumnHeader>State</Table.ColumnHeader>
            {extra && <Table.ColumnHeader>{extra.label}</Table.ColumnHeader>}
            <Table.ColumnHeader display={wide}>Kind</Table.ColumnHeader>
            <Table.ColumnHeader textAlign='end' display={medium}>
              People who voted
            </Table.ColumnHeader>
            <Table.ColumnHeader textAlign='end' display={wide}>
              Ballots
            </Table.ColumnHeader>
            <Table.ColumnHeader display={medium}>Voting ends</Table.ColumnHeader>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {loading && !elections ? (
            <TableRowsSkeleton rows={rows} columns={extra ? 3 : 2} />
          ) : (
            elections?.map((e) => (
              <Table.Row key={e.electionId} data-testid='election-row' data-election={e.electionId}>
                <Table.Cell maxW={{ base: '56vw', md: '420px' }}>
                  <Link asChild variant='plain' fontWeight='bold' overflowWrap='anywhere' data-testid='election-link'>
                    <RouterLink to={`/elections/${e.electionId}`}>{electionName(e.electionId, e.title)}</RouterLink>
                  </Link>
                  <ElectionTell election={e} twin={twins.has(e.electionId)} />
                </Table.Cell>
                <Table.Cell>
                  <ElectionStateTag state={e.state} />
                </Table.Cell>
                {extra && <Table.Cell>{extra.cell(e)}</Table.Cell>}
                <Table.Cell display={wide}>
                  <ModeTag verified={e.verified} />
                </Table.Cell>
                <Table.Cell textAlign='end' fontFamily='mono' display={medium}>
                  {count(e.voterCount)}
                </Table.Cell>
                <Table.Cell textAlign='end' fontFamily='mono' display={wide}>
                  {count(e.ballotCount)}
                </Table.Cell>
                <Table.Cell display={medium}>
                  <Text fontSize='sm' color='fg.muted'>
                    {/* Closed before its signed end: the date ahead would read as still open. */}
                    {VOTING.includes(e.state) || Date.parse(e.end) <= Date.now() ? <RelativeTime value={e.end} /> : 'closed'}
                  </Text>
                </Table.Cell>
              </Table.Row>
            ))
          )}
        </Table.Body>
      </Table.Root>
    </Table.ScrollArea>
  )
}
