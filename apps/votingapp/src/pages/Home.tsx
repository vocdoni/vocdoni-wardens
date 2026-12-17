import { Box, Button, Flex, Grid, Heading, SimpleGrid, Table, Text } from '@chakra-ui/react'
import { LuExternalLink, LuPlus, LuSearch, LuUsers, LuVote } from 'react-icons/lu'
import { Link as RouterLink } from 'react-router'
import { useInfo } from '~api/hooks'
import { EmptyState } from '~components/shared/EmptyState'
import { HashDisplay } from '~components/shared/HashDisplay'
import { QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { StatTile } from '~components/shared/StatTile'
import { ModeTag } from '~components/shared/Tags'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { hubHost } from '~config/hubs'
import { useHub } from '~contexts/HubContext'
import { electionsOfHub } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'
import { count, plural, utc } from '~utils/format'

const Step = ({ icon, title, children }: { icon: React.ReactNode; title: string; children: React.ReactNode }) => (
  <Box>
    <Flex align='center' gap={2} mb={1} color='primary'>
      {icon}
      <Text fontWeight='bold' color='fg'>
        {title}
      </Text>
    </Flex>
    <Text fontSize='sm' color='fg.muted'>
      {children}
    </Text>
  </Box>
)

const medium = { base: 'none', md: 'table-cell' } as const

const HomePage = () => {
  const { hubUrl, preset } = useHub()
  const info = useInfo()
  const { elections } = useStoredElections()
  const mine = electionsOfHub(elections, hubUrl)
  const explorer = explorerLinks(readExplorerUrl())
  const byState = info.data?.elections
  const total = byState ? Object.values(byState).reduce((a, b) => a + b, 0) : undefined

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title={preset?.name ?? hubHost(hubUrl)}
        badges={info.data && <ModeTag verified={info.data.verified} />}
        subtitle={<>Elections this browser created on the hub at {hubUrl}.</>}
        actions={
          <Button asChild size='sm'>
            <RouterLink to='/new'>
              <LuPlus /> New election
            </RouterLink>
          </Button>
        }
      />

      {info.isError ? (
        <QueryError error={info.error} onRetry={() => void info.refetch()} />
      ) : (
        <SimpleGrid columns={{ base: 2, md: 4 }} gap={3} aria-label='Hub figures'>
          <StatTile label='Elections on the hub' value={count(total)} />
          <StatTile label='Voting open' value={count(byState?.ready)} />
          <StatTile label='Finished' value={count(byState?.finished)} />
          <StatTile
            label='Wardens connected'
            value={info.data ? `${info.data.wardensConnected} of ${info.data.wardens}` : '—'}
            help='A committee needs this many trusted wardens online'
          />
        </SimpleGrid>
      )}

      <PageSection
        title='My elections'
        subtitle='Created from this browser, which holds their organizer and voter keys.'
        right={
          <Button asChild size='xs' variant='outline'>
            <a href={explorer.home} target='_blank' rel='noreferrer'>
              Open the explorer <LuExternalLink />
            </a>
          </Button>
        }
      >
        {mine.length === 0 ? (
          <EmptyState
            icon={LuVote}
            title='No elections yet on this hub'
            hint='Create one, cast a few ballots, and watch them arrive in the explorer.'
          >
            <Button asChild size='sm' mt={2}>
              <RouterLink to='/new'>
                <LuPlus /> New election
              </RouterLink>
            </Button>
          </EmptyState>
        ) : (
          <Table.ScrollArea>
            <Table.Root size='md' variant='outline' aria-label='My elections'>
              <Table.Header>
                <Table.Row>
                  <Table.ColumnHeader>Title</Table.ColumnHeader>
                  <Table.ColumnHeader>Election</Table.ColumnHeader>
                  <Table.ColumnHeader display={medium}>Ballot</Table.ColumnHeader>
                  <Table.ColumnHeader textAlign='end'>Voters</Table.ColumnHeader>
                  <Table.ColumnHeader display={medium}>Voting ends</Table.ColumnHeader>
                  <Table.ColumnHeader />
                </Table.Row>
              </Table.Header>
              <Table.Body>
                {mine.map((e) => (
                  <Table.Row key={e.electionId}>
                    <Table.Cell fontWeight='bold'>{e.title || 'Untitled'}</Table.Cell>
                    <Table.Cell>
                      <HashDisplay value={e.electionId} to={`/elections/${e.electionId}`} copyLabel='Election id' fontSize='sm' />
                    </Table.Cell>
                    <Table.Cell display={medium}>
                      <Text fontSize='sm'>
                        {plural(e.numFields, 'field')}, 0 to {e.maxValue}
                      </Text>
                    </Table.Cell>
                    <Table.Cell textAlign='end' fontVariantNumeric='tabular-nums'>
                      {count(e.voters.length + e.externalVoterIds.length)}
                    </Table.Cell>
                    <Table.Cell display={medium}>
                      <Text fontSize='sm' color='fg.muted' whiteSpace='nowrap'>
                        {utc(e.end)}
                      </Text>
                    </Table.Cell>
                    <Table.Cell textAlign='end'>
                      <Button asChild size='xs'>
                        <RouterLink to={`/elections/${e.electionId}`}>Open</RouterLink>
                      </Button>
                    </Table.Cell>
                  </Table.Row>
                ))}
              </Table.Body>
            </Table.Root>
          </Table.ScrollArea>
        )}
      </PageSection>

      <Box bg='bg.subtle' border='1px solid' borderColor='border' borderRadius='lg' p={{ base: 4, md: 6 }}>
        <Heading size='lg' mb={4}>
          How it works
        </Heading>
        <SimpleGrid columns={{ base: 1, md: 3 }} gap={6}>
          <Step icon={<LuPlus />} title='Create'>
            This app makes an organizer key and a few voter keys, puts the voters in a census and asks the hub to
            run the election. The wardens then hold a key ceremony.
          </Step>
          <Step icon={<LuUsers />} title='Vote'>
            Once voting is open, cast a ballot for each voter. The ballot is Shamir-shared and sealed in the
            browser; the hub logs it under the wardens’ custody certificate.
          </Step>
          <Step icon={<LuSearch />} title='Watch'>
            Every election and ballot links to the explorer, where the log fills up live and the result is
            re-checked in your browser once voting closes.
          </Step>
        </SimpleGrid>
      </Box>
    </Grid>
  )
}

export default HomePage
