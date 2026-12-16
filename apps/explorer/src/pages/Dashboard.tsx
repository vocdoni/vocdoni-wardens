import { Box, Button, Flex, Grid, Heading, SimpleGrid, Stack, Text } from '@chakra-ui/react'
import { LuArrowRight, LuFileCheck, LuListChecks, LuShieldCheck } from 'react-icons/lu'
import { Link as RouterLink } from 'react-router'
import { useElections, useInfo, useWardens } from '~api/hooks'
import { ElectionsTable } from '~components/election/ElectionsTable'
import { EmptyState } from '~components/shared/EmptyState'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { StatTile } from '~components/shared/StatTile'
import { ModeTag } from '~components/shared/Tags'
import { hubHost } from '~config/hubs'
import { useHub } from '~contexts/HubContext'
import { count } from '~utils/format'

const HowTo = ({ icon, title, children }: { icon: React.ReactNode; title: string; children: React.ReactNode }) => (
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

const DashboardPage = () => {
  const { hubUrl, preset } = useHub()
  const info = useInfo()
  const elections = useElections(0, 6)
  const wardens = useWardens(0, 12)
  const byState = info.data?.elections
  const total = byState ? Object.values(byState).reduce((a, b) => a + b, 0) : undefined

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title={preset?.name ?? hubHost(hubUrl)}
        badges={info.data && <ModeTag verified={info.data.verified} />}
        subtitle={
          <>
            A read-only view of the hub at {hubUrl}. <HubReported>Everything on these pages is reported by the hub</HubReported>
          </>
        }
        actions={
          <Button asChild size='sm'>
            <RouterLink to='/verify'>
              <LuFileCheck /> Check a receipt
            </RouterLink>
          </Button>
        }
      />

      {info.isError ? (
        <QueryError error={info.error} onRetry={() => void info.refetch()} />
      ) : (
        <SimpleGrid columns={{ base: 2, md: 3, xl: 6 }} gap={3} aria-label='Hub figures'>
          <StatTile label='Elections' value={count(total)} />
          <StatTile label='Voting open' value={count(byState?.ready)} />
          <StatTile
            label='In progress'
            value={count(byState ? byState.key_ceremony + byState.closing + byState.tallying : undefined)}
            help='Key ceremony, closing or tallying'
          />
          <StatTile label='Finished' value={count(byState?.finished)} />
          <StatTile label='Failed' value={count(byState?.failed)} />
          <StatTile
            label='Wardens connected'
            value={info.data ? `${info.data.wardensConnected} of ${info.data.wardens}` : '—'}
            help={info.data ? `Protocol v${info.data.protocolVersion}, schema ${info.data.hubSchemaVersion}` : undefined}
          />
        </SimpleGrid>
      )}

      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 2fr) minmax(0, 1fr)' }} alignItems='start'>
        <PageSection
          title='Latest elections'
          right={
            <Button asChild size='xs' variant='outline'>
              <RouterLink to='/elections'>
                All elections <LuArrowRight />
              </RouterLink>
            </Button>
          }
        >
          {elections.isError ? (
            <QueryError error={elections.error} onRetry={() => void elections.refetch()} />
          ) : elections.data?.elections.length === 0 ? (
            <EmptyState title='No elections yet' hint='This hub has not run an election.' />
          ) : (
            <ElectionsTable elections={elections.data?.elections} loading={elections.isLoading} rows={6} />
          )}
        </PageSection>

        <PageSection
          title='Wardens'
          subtitle='The hub’s registry. It is not a trust anchor.'
          right={
            <Button asChild size='xs' variant='outline'>
              <RouterLink to='/wardens'>Details</RouterLink>
            </Button>
          }
        >
          {wardens.isError ? (
            <QueryError error={wardens.error} onRetry={() => void wardens.refetch()} />
          ) : wardens.data?.wardens.length === 0 ? (
            <EmptyState py={6} title='No wardens registered' />
          ) : (
            <Stack as='ul' gap={2} listStyleType='none' m={0} p={0} aria-label='Wardens'>
              {(wardens.data?.wardens ?? []).map((w) => (
                <Flex as='li' key={w.wardenId} align='center' justify='space-between' gap={3}>
                  <Text fontSize='sm' fontWeight='bold' truncate>
                    {w.displayName || 'unnamed warden'}
                  </Text>
                  <Flex align='center' gap={2} flexShrink={0}>
                    <Box boxSize='8px' borderRadius='full' bg={w.connected ? 'green.solid' : 'fg.subtle'} aria-hidden />
                    <Text fontSize='xs' color='fg.muted'>
                      {w.connected ? 'connected' : 'offline'}
                    </Text>
                  </Flex>
                </Flex>
              ))}
            </Stack>
          )}
        </PageSection>
      </Grid>

      <Box bg='bg.subtle' border='1px solid' borderColor='border' borderRadius='lg' p={{ base: 4, md: 6 }}>
        <Heading size='lg' mb={4}>
          Reading is not verifying
        </Heading>
        <SimpleGrid columns={{ base: 1, md: 3 }} gap={6}>
          <HowTo icon={<LuListChecks />} title='Browse'>
            Elections, batches, ballots and results are shown as the hub reports them. A hub can show anything.
          </HowTo>
          <HowTo icon={<LuShieldCheck />} title='Verify'>
            On an election’s page, the verifier re-checks the log, every ballot’s eligibility and the tally in your
            browser, against a list of wardens you trust.
          </HowTo>
          <HowTo icon={<LuFileCheck />} title='Check a receipt'>
            If you voted, your receipt shows whether your ballot was counted, without revealing how you voted.
          </HowTo>
        </SimpleGrid>
      </Box>
    </Grid>
  )
}

export default DashboardPage
