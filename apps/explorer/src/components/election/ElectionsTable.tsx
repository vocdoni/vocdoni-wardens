import { Table, Text } from '@chakra-ui/react'
import { HashDisplay } from '~components/shared/HashDisplay'
import { TableRowsSkeleton } from '~components/shared/LoadingSkeleton'
import { ElectionStateTag, ModeTag } from '~components/shared/Tags'
import type { ElectionSummary } from '~types/api'
import { count, utc } from '~utils/format'

interface Props {
  elections?: ElectionSummary[]
  loading?: boolean
  rows?: number
}

const wide = { base: 'none', lg: 'table-cell' } as const
const medium = { base: 'none', md: 'table-cell' } as const

/** The election list. Elections have no title in the protocol, so the id is the name. */
export const ElectionsTable = ({ elections, loading, rows = 8 }: Props) => (
  <Table.ScrollArea>
    <Table.Root size='md' variant='outline' aria-label='Elections'>
      <Table.Header>
        <Table.Row>
          <Table.ColumnHeader>Election</Table.ColumnHeader>
          <Table.ColumnHeader>State</Table.ColumnHeader>
          <Table.ColumnHeader display={medium}>Mode</Table.ColumnHeader>
          <Table.ColumnHeader display={wide}>Eligibility</Table.ColumnHeader>
          <Table.ColumnHeader textAlign='end'>Ballots</Table.ColumnHeader>
          <Table.ColumnHeader textAlign='end' display={medium}>
            Voters
          </Table.ColumnHeader>
          <Table.ColumnHeader display={wide}>Voting ends</Table.ColumnHeader>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {loading && !elections ? (
          <TableRowsSkeleton rows={rows} columns={4} />
        ) : (
          elections?.map((e) => (
            <Table.Row key={e.electionId}>
              <Table.Cell>
                <HashDisplay value={e.electionId} to={`/elections/${e.electionId}`} copyLabel='Election id' fontSize='sm' />
              </Table.Cell>
              <Table.Cell>
                <ElectionStateTag state={e.state} />
              </Table.Cell>
              <Table.Cell display={medium}>
                <ModeTag verified={e.verified} />
              </Table.Cell>
              <Table.Cell display={wide}>
                <Text fontSize='sm'>{e.eligibility === 'census' ? 'Census' : 'CSP credentials'}</Text>
              </Table.Cell>
              <Table.Cell textAlign='end' fontVariantNumeric='tabular-nums'>
                {count(e.ballotCount)}
              </Table.Cell>
              <Table.Cell textAlign='end' fontVariantNumeric='tabular-nums' display={medium}>
                {count(e.voterCount)}
              </Table.Cell>
              <Table.Cell display={wide}>
                <Text fontSize='sm' color='fg.muted' whiteSpace='nowrap'>
                  {utc(e.end)}
                </Text>
              </Table.Cell>
            </Table.Row>
          ))
        )}
      </Table.Body>
    </Table.Root>
  </Table.ScrollArea>
)
