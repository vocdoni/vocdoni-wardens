import { Box, Flex, Grid, SimpleGrid, Skeleton, Text } from '@chakra-ui/react'
import { ActivityBars, count, Gauge, PageSection, Term } from '@vocdoni/wardens-ui'
import { LuBan, LuInbox, LuListChecks, LuRepeat, LuUsers } from 'react-icons/lu'
import { useActivity } from '~api/hooks'
import { Figure } from '~components/shared/Figure'
import { revotes, TEXT } from '~election/present'
import type { ElectionDetail, ResultDetail } from '~types/api'

interface Props {
  election: ElectionDetail
  result?: ResultDetail
}

/** Who took part, as the hub reports it: turnout, revotes, exclusions and ballots over time. */
export const ParticipationTab = ({ election, result }: Props) => {
  const eligibility = election.params.eligibility
  const live = election.state === 'ready'
  const activity = useActivity(election.electionId, live)
  const counted = result?.countedCount
  const a = activity.data
  const buckets = a ? a.counts.map((n, i) => ({ start: (a.from + i * a.bucketSeconds) * 1000, count: n })) : []
  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageSection
        title='Turnout'
        subtitle={
          eligibility.type === 'census'
            ? 'How many of the people on the voter list have voted.'
            : 'This election has no fixed voter list, so there is no turnout percentage.'
        }
      >
        <Flex gap={8} align='center' wrap='wrap' data-testid='turnout' data-eligibility={eligibility.type}>
          {eligibility.type === 'census' ? (
            <>
              <Gauge value={election.voterCount} total={eligibility.size} label='Turnout' unit='voters' />
              <Text fontSize='sm' color='fg.muted' flex='1' minW='220px'>
                The <Term id='census'>census</Term> lists{' '}
                <Text as='span' fontFamily='mono' color='fg'>
                  {count(eligibility.size)}
                </Text>{' '}
                people who can vote. It was fixed when the election was created and cannot grow.
              </Text>
            </>
          ) : (
            <Box>
              <Text fontFamily='mono' fontSize='4xl' fontWeight='medium' lineHeight='short' data-testid='csp-voters'>
                {count(election.voterCount)}
              </Text>
              <Text fontSize='sm'>
                {election.voterCount === 1 ? 'person has voted' : 'people have voted'}; up to{' '}
                <Text as='span' fontFamily='mono'>
                  {count(eligibility.maxVoters)}
                </Text>{' '}
                may take part.
              </Text>
              <Text fontSize='sm' color='fg.muted' mt={2} maxW='lg'>
                A <Term id='csp'>credential service</Term> decides who may vote and gives each voter a pass.
              </Text>
            </Box>
          )}
        </Flex>
      </PageSection>

      <SimpleGrid columns={{ base: 2, lg: counted === undefined ? 4 : 5 }} gap={3} aria-label='Participation figures'>
        <Figure icon={<LuUsers />} label='People who voted' value={count(election.voterCount)} help='Each person counts once' data-testid='figure-voters' />
        <Figure icon={<LuInbox />} label='Ballots received' value={count(election.ballotCount)} help='Every ballot in the log' data-testid='figure-ballots' />
        <Figure
          icon={<LuRepeat />}
          label={<Term id='revote'>Replaced ballots</Term>}
          value={count(revotes(election.ballotCount, election.voterCount))}
          help='Earlier ballots of people who voted again. Only the latest one counts'
          data-testid='figure-revotes'
        />
        <Figure
          icon={<LuBan />}
          label={<Term id='excluded'>Excluded</Term>}
          value={election.excludedCount === null ? '—' : count(election.excludedCount)}
          help={election.excludedCount === null ? 'Known once voting has closed' : 'Left out of the count'}
          data-testid='figure-excluded'
        />
        {counted !== undefined && (
          <Figure
            icon={<LuListChecks />}
            label={<Term id='counted-set'>Counted</Term>}
            value={counted === null ? '—' : count(counted)}
            help={counted === null ? 'Known once the election has finished' : 'Ballots that make up the results'}
            data-testid='figure-counted'
          />
        )}
      </SimpleGrid>

      {activity.isPending ? (
        <Skeleton height='220px' borderRadius='lg' />
      ) : activity.data ? (
        <PageSection title='Ballots over time' subtitle='When ballots were sent, revotes included.'>
          <ActivityBars
            title='Ballots received over time'
            buckets={buckets}
            unit={{ one: 'ballot', many: 'ballots' }}
            caption={`Times are ${TEXT.devices}: each ballot carries the time its voter's device signed, which the hub cannot change.`}
          />
        </PageSection>
      ) : (
        <Text fontSize='sm' color='fg.muted' data-testid='activity-unavailable'>
          Ballots over time: not available on this hub.
        </Text>
      )}
    </Grid>
  )
}
