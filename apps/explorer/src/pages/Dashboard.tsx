import { Box, Button, Flex, Grid, Heading, SimpleGrid, Skeleton, Text } from '@chakra-ui/react'
import { ELECTION_STATES, stateCount } from '@vocdoni/wardens-sdk'
import {
  count,
  Donut,
  EmptyState,
  hubHost,
  ModeTag,
  PageHeader,
  PageSection,
  QueryError,
  stateLabel,
  Term,
  useHub,
  useInfo,
  type VizColor,
} from '@vocdoni/wardens-ui'
import { LuArrowRight, LuCircleCheck, LuFileCheck, LuLandmark, LuShield, LuVote } from 'react-icons/lu'
import { Link as RouterLink } from 'react-router'
import { useElections, useWardens } from '~api/hooks'
import { ElectionsTable } from '~components/election/ElectionsTable'
import { WardenStrip } from '~components/home/WardenStrip'
import { Figure } from '~components/shared/Figure'
import { HubSays } from '~components/shared/HubSays'
import type { ElectionState } from '~types/api'

// A state colour only where the part means a state of health; the rest take series colours.
const STATE_COLORS: Record<ElectionState, VizColor> = {
  ready: 's1',
  key_ceremony: 's2',
  closing: 's3',
  tallying: 's4',
  finished: 'good',
  failed: 'critical',
}

const Step = ({ n, title, children }: { n: number; title: string; children: React.ReactNode }) => (
  <Flex gap={3} align='flex-start'>
    <Flex
      boxSize='28px'
      borderRadius='full'
      border='1.5px solid'
      borderColor='fg'
      align='center'
      justify='center'
      fontFamily='mono'
      fontSize='sm'
      flexShrink={0}
      aria-hidden
    >
      {n}
    </Flex>
    <Box>
      <Text fontWeight='bold'>{title}</Text>
      <Text fontSize='sm' color='fg.muted'>
        {children}
      </Text>
    </Box>
  </Flex>
)

const DashboardPage = () => {
  const { hubUrl, preset } = useHub()
  const info = useInfo()
  const elections = useElections(0, 6)
  const wardens = useWardens(0, 12)
  const total = info.data ? ELECTION_STATES.reduce((sum, s) => sum + stateCount(info.data, s), 0) : undefined

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title={preset?.name ?? hubHost(hubUrl)}
        badges={info.data && <ModeTag verified={info.data.verified} />}
        subtitle={
          <Text as='span'>
            A public window on the elections of the <Term id='hub'>hub</Term> at {hubHost(hubUrl)}, the server that
            collects the sealed ballots: who guards them, how many people voted and what the results are.
          </Text>
        }
        actions={
          <Button asChild size='sm'>
            <RouterLink to='/verify'>
              <LuFileCheck /> Check your vote
            </RouterLink>
          </Button>
        }
      />

      {info.isError ? (
        <QueryError error={info.error} onRetry={() => void info.refetch()} />
      ) : (
        <SimpleGrid columns={{ base: 2, lg: 4 }} gap={3} aria-label='Hub figures'>
          <Figure icon={<LuLandmark />} label='Elections' value={count(total)} help='Run on this hub so far' data-testid='tile-elections' />
          <Figure icon={<LuVote />} label='Voting open' value={count(info.data?.elections.ready)} help='Accepting ballots now' data-testid='tile-open' />
          <Figure icon={<LuCircleCheck />} label='Finished' value={count(info.data?.elections.finished)} help='Results published' data-testid='tile-finished' />
          <Figure
            icon={<LuShield />}
            label={<Term id='warden'>Wardens</Term>}
            value={info.data ? `${info.data.wardensConnected} online of ${info.data.wardens}` : '—'}
            help='connected right now, which is not a check of their work'
            data-testid='tile-wardens'
          />
        </SimpleGrid>
      )}

      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 2fr) minmax(0, 3fr)' }} alignItems='stretch'>
        <PageSection title='Elections by state' right={<HubSays />}>
          {info.data ? (
            <Donut
              totalLabel='elections'
              segments={ELECTION_STATES.map((s) => ({ id: s, label: stateLabel(s), value: stateCount(info.data, s), color: STATE_COLORS[s] }))}
              data-testid='states-donut'
            />
          ) : (
            <Skeleton height='168px' />
          )}
        </PageSection>
        <PageSection
          title='Wardens'
          subtitle='Independent guardians who each hold a share of every sealed ballot. None of them can open a ballot alone.'
          right={
            <Button asChild size='xs' variant='outline'>
              <RouterLink to='/wardens'>
                All wardens <LuArrowRight />
              </RouterLink>
            </Button>
          }
        >
          {wardens.isError ? (
            <QueryError error={wardens.error} onRetry={() => void wardens.refetch()} />
          ) : !wardens.data ? (
            <Skeleton height='96px' />
          ) : wardens.data.wardens.length === 0 ? (
            <EmptyState py={6} title='No wardens registered' />
          ) : (
            <WardenStrip wardens={wardens.data.wardens} />
          )}
        </PageSection>
      </Grid>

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

      <Box bg='bg.subtle' border='1px solid' borderColor='border' borderRadius='lg' p={{ base: 4, md: 6 }} data-testid='how-entry'>
        <Flex justify='space-between' align='center' gap={4} wrap='wrap' mb={5}>
          <Box>
            <Heading size='lg'>How it works, in three steps</Heading>
            <Text fontSize='sm' color='fg.muted' mt={1}>
              Reading this site is not the same as checking an election. Here is the difference.
            </Text>
          </Box>
          <Button asChild variant='outline' size='sm'>
            <RouterLink to='/how-it-works'>
              See how it works <LuArrowRight />
            </RouterLink>
          </Button>
        </Flex>
        <SimpleGrid columns={{ base: 1, md: 3 }} gap={6}>
          <Step n={1} title='Voters seal their ballots'>
            Each ballot is locked on the voter&rsquo;s own device and split into shares, one per warden. The hub logs it
            and cannot read it.
          </Step>
          <Step n={2} title='Wardens open only the totals'>
            After voting closes, enough wardens together add up their shares. Out come the totals, never a single
            ballot.
          </Step>
          <Step n={3} title='Anyone can check'>
            This site shows what the hub reports. On an election&rsquo;s page your browser can redo the count, and a
            voter can check their own ballot with a code.
          </Step>
        </SimpleGrid>
      </Box>
    </Grid>
  )
}

export default DashboardPage
