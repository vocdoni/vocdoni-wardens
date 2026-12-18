import { Grid, Link, Table, Tag, Text } from '@chakra-ui/react'
import { parseTrustedWardens } from '@vocdoni/wardens-sdk'
import { EmptyState, HashDisplay, Notice, PageHeader, PageSection, plural, QueryError, Term, TrustListEditor, useHub } from '@vocdoni/wardens-ui'
import { useMemo } from 'react'
import { Link as RouterLink } from 'react-router'
import { useWardens } from '~api/hooks'
import { TableRowsSkeleton } from '~components/shared/LoadingSkeleton'
import { HubSays } from '~components/shared/HubSays'
import { OnlineNotice, WardenConnection, wardenName, WardenSeen, WardenWork } from '~components/warden/wardenStatus'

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
            <Term id='warden'>Wardens</Term> are independent guardians who each hold a share of every sealed ballot. A
            ballot is sealed on the voter&rsquo;s device and split into shares, one per warden: no warden can open a
            ballot alone.
          </Text>
        }
      />
      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 2fr) minmax(0, 1fr)' }} alignItems='start'>
        <PageSection
          title='Wardens known to this hub'
          subtitle='Whether each one is online, and what it did lately. Select a warden to see the elections it guards.'
          right={<HubSays />}
        >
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
                    <Table.ColumnHeader>Right now</Table.ColumnHeader>
                    <Table.ColumnHeader>What it did</Table.ColumnHeader>
                    <Table.ColumnHeader>
                      <Term id='trusted-wardens'>Trusted list</Term>
                    </Table.ColumnHeader>
                    <Table.ColumnHeader display={{ base: 'none', '2xl': 'table-cell' }}>Warden id</Table.ColumnHeader>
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
                        <Table.Cell whiteSpace='normal' minW='200px'>
                          <Text fontSize='sm' data-testid='warden-elections'>
                            {w.electionCount === undefined ? 'Elections guarded: not available' : `Guards ${plural(w.electionCount, 'election')}`}
                          </Text>
                          <Text fontSize='xs' color='fg.muted'>
                            <WardenWork wardenId={w.wardenId} />
                          </Text>
                        </Table.Cell>
                        <Table.Cell>
                          <TrustedTag trusted={trusted} slhPk={w.slhPk} />
                        </Table.Cell>
                        <Table.Cell display={{ base: 'none', '2xl': 'table-cell' }}>
                          <HashDisplay value={w.wardenId} copyLabel='Warden id' />
                        </Table.Cell>
                      </Table.Row>
                    ))
                  )}
                </Table.Body>
              </Table.Root>
            </Table.ScrollArea>
          )}
          <Grid mt={4}>
            <OnlineNotice />
          </Grid>
        </PageSection>
        <PageSection title='Which wardens a check trusts' subtitle='For auditors: the list every check on this site is held against.'>
          <Notice status='warning' title='This table is the hub’s word, not proof'>
            The hub chooses which wardens it shows here. So a check does not ask the hub who the wardens are: it uses the{' '}
            <Term id='trusted-wardens'>trusted wardens list</Term> below, which should come from the election&rsquo;s
            organizer or the wardens themselves. You can leave it as it is.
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
