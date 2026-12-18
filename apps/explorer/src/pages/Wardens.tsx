import { Grid, Link, Table, Tag, Text } from '@chakra-ui/react'
import { parseTrustedWardens } from '@vocdoni/wardens-sdk'
import { count, EmptyState, HashDisplay, HubReported, Notice, PageHeader, PageSection, QueryError, Term, TrustListEditor, useHub } from '@vocdoni/wardens-ui'
import { useMemo } from 'react'
import { Link as RouterLink } from 'react-router'
import { useWardens } from '~api/hooks'
import { TableRowsSkeleton } from '~components/shared/LoadingSkeleton'
import { WardenConnection, wardenName, WardenSeen } from '~components/warden/wardenStatus'

/** The public keys the selected trusted list names, for display only: the verifier does the real check. */
export const useTrustedKeys = () => {
  const { resolved } = useHub().trust
  return useMemo(() => {
    if (resolved.status !== 'ready') return undefined
    try {
      return new Set(parseTrustedWardens(resolved.text).map((w) => w.slhPk))
    } catch {
      return undefined
    }
  }, [resolved])
}

export const TrustedTag = ({ trusted, slhPk }: { trusted: Set<string> | undefined; slhPk: string }) =>
  trusted === undefined ? (
    <Text as='span' fontSize='sm' color='fg.muted'>
      no list selected
    </Text>
  ) : (
    <Tag.Root colorPalette={trusted.has(slhPk) ? 'green' : 'red'}>
      <Tag.Label>{trusted.has(slhPk) ? 'Listed' : 'Not listed'}</Tag.Label>
    </Tag.Root>
  )

const WardensPage = () => {
  const q = useWardens()
  const trusted = useTrustedKeys()
  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title='Wardens'
        subtitle={
          <Text as='span'>
            <Term id='warden'>Wardens</Term> are the independent parties that guard elections. Each holds one share of every
            sealed ballot and none can open a ballot alone.
          </Text>
        }
      />
      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 2fr) minmax(0, 1fr)' }} alignItems='start'>
        <PageSection title='Wardens known to this hub' subtitle='Select a warden to see the elections it guards.' right={<HubReported />}>
          {q.isError ? (
            <QueryError error={q.error} onRetry={() => void q.refetch()} />
          ) : q.data?.wardens.length === 0 ? (
            <EmptyState title='No wardens registered' />
          ) : (
            <Table.ScrollArea>
              <Table.Root size='md' variant='outline' aria-label='Wardens registry'>
                <Table.Header>
                  <Table.Row>
                    <Table.ColumnHeader>Warden</Table.ColumnHeader>
                    <Table.ColumnHeader>Connection</Table.ColumnHeader>
                    <Table.ColumnHeader textAlign='end'>Elections served</Table.ColumnHeader>
                    <Table.ColumnHeader>In your trusted list</Table.ColumnHeader>
                    <Table.ColumnHeader display={{ base: 'none', lg: 'table-cell' }}>Warden id</Table.ColumnHeader>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {!q.data ? (
                    <TableRowsSkeleton rows={3} columns={4} />
                  ) : (
                    q.data.wardens.map((w) => (
                      <Table.Row key={w.wardenId} data-testid='warden-row'>
                        <Table.Cell>
                          <Link asChild variant='plain' fontWeight='bold'>
                            <RouterLink to={`/wardens/${w.wardenId}`}>{wardenName(w)}</RouterLink>
                          </Link>
                        </Table.Cell>
                        <Table.Cell>
                          <WardenConnection connected={w.connected} />
                          <Text fontSize='xs' color='fg.muted'>
                            <WardenSeen warden={w} />
                          </Text>
                        </Table.Cell>
                        <Table.Cell textAlign='end' fontFamily='mono' data-testid='warden-elections'>
                          {w.electionCount === undefined ? 'not available' : count(w.electionCount)}
                        </Table.Cell>
                        <Table.Cell>
                          <TrustedTag trusted={trusted} slhPk={w.slhPk} />
                        </Table.Cell>
                        <Table.Cell display={{ base: 'none', lg: 'table-cell' }}>
                          <HashDisplay value={w.wardenId} copyLabel='Warden id' />
                        </Table.Cell>
                      </Table.Row>
                    ))
                  )}
                </Table.Body>
              </Table.Root>
            </Table.ScrollArea>
          )}
        </PageSection>
        <PageSection title='Your trusted wardens' subtitle='The anchor of every check you run against this hub.'>
          <Notice status='warning' title='The list on this page is not proof'>
            The hub decides what appears in its own registry. A check never takes its wardens from the hub it is checking:
            it uses the <Term id='trusted-wardens'>trusted wardens list</Term> you set here, which should come from the
            organizer or the wardens themselves.
          </Notice>
          <Grid mt={4}>
            <TrustListEditor />
          </Grid>
        </PageSection>
      </Grid>
    </Grid>
  )
}

export default WardensPage
