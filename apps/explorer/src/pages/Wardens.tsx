import { Box, Flex, Grid, Table, Tag, Text } from '@chakra-ui/react'
import { parseTrustedWardens } from '@vocdoni/wardens-sdk'
import { useMemo } from 'react'
import { useWardens } from '~api/hooks'
import { TrustListEditor } from '~components/hub/TrustListEditor'
import { EmptyState } from '~components/shared/EmptyState'
import { HashDisplay } from '~components/shared/HashDisplay'
import { TableRowsSkeleton } from '~components/shared/LoadingSkeleton'
import { HubReported, Notice, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { useHub } from '~contexts/HubContext'

const WardensPage = () => {
  const q = useWardens()
  const { trust } = useHub()
  const { resolved } = trust

  // Display only: which registry rows the selected list names. The verifier does the real check.
  const trusted = useMemo(() => {
    if (resolved.status !== 'ready') return undefined
    try {
      return new Set(parseTrustedWardens(resolved.text).map((w) => w.slhPk))
    } catch {
      return undefined
    }
  }, [resolved])

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title='Wardens'
        subtitle='Wardens hold the keys that open ballots, and never more than a share each. This is the hub’s registry of them.'
      />

      <Notice status='warning' title='This list is not a trust anchor'>
        The hub decides what appears here. A verifier never takes its wardens from the hub it is checking: it uses the
        trusted-wardens list you supply below.
      </Notice>

      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 2fr) minmax(0, 1fr)' }} alignItems='start'>
        <PageSection title='Registry' right={<HubReported />}>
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
                    <Table.ColumnHeader>In your trusted list</Table.ColumnHeader>
                    <Table.ColumnHeader display={{ base: 'none', md: 'table-cell' }}>Public key</Table.ColumnHeader>
                    <Table.ColumnHeader display={{ base: 'none', lg: 'table-cell' }}>Warden id</Table.ColumnHeader>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {!q.data ? (
                    <TableRowsSkeleton rows={3} columns={3} />
                  ) : (
                    q.data.wardens.map((w) => (
                      <Table.Row key={w.wardenId}>
                        <Table.Cell fontWeight='bold'>{w.displayName || 'unnamed warden'}</Table.Cell>
                        <Table.Cell>
                          <Flex align='center' gap={2}>
                            <Box boxSize='8px' borderRadius='full' bg={w.connected ? 'green.solid' : 'fg.subtle'} aria-hidden />
                            <Text fontSize='sm'>{w.connected ? 'Connected' : 'Offline'}</Text>
                          </Flex>
                        </Table.Cell>
                        <Table.Cell>
                          {trusted === undefined ? (
                            <Text fontSize='sm' color='fg.muted'>
                              no list selected
                            </Text>
                          ) : (
                            <Tag.Root colorPalette={trusted.has(w.slhPk) ? 'green' : 'red'}>
                              <Tag.Label>{trusted.has(w.slhPk) ? 'Listed' : 'Not listed'}</Tag.Label>
                            </Tag.Root>
                          )}
                        </Table.Cell>
                        <Table.Cell display={{ base: 'none', md: 'table-cell' }}>
                          <HashDisplay value={w.slhPk} copyLabel='Public key' />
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
          <TrustListEditor />
        </PageSection>
      </Grid>
    </Grid>
  )
}

export default WardensPage
