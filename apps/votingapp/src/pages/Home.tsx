import { Box, Button, Flex, Grid, Heading, SimpleGrid, Stack, Tag, Text } from '@chakra-ui/react'
import { useQuery } from '@tanstack/react-query'
import { EmptyState, PageHeader, QueryError, useHub, useInfo } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import { LuChevronRight, LuGlobe, LuLink, LuMail, LuPencilLine, LuPlus, LuSend, LuShieldCheck, LuVote } from 'react-icons/lu'
import { Link as RouterLink } from 'react-router'
import { POLL_MS } from '~api/hooks'
import { Plain, StateBadge } from '~components/help/Plain'
import { localTime } from '~lib/format'
import { electionsOfHub, type StoredElection } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'

const ACCESS: Record<StoredElection['access'], { label: string; icon: ReactNode }> = {
  links: { label: 'Personal links', icon: <LuLink /> },
  email: { label: 'E-mail invitations', icon: <LuMail /> },
  open: { label: 'Open link', icon: <LuGlobe /> },
}

const Step = ({ icon, title, children }: { icon: ReactNode; title: string; children: ReactNode }) => (
  <Box>
    <Flex align='center' gap={2} mb={1} color='primary' fontSize='20px'>
      {icon}
      <Text fontWeight='bold' color='fg' fontSize='md'>
        {title}
      </Text>
    </Flex>
    <Text fontSize='sm' color='fg.muted'>
      {children}
    </Text>
  </Box>
)

/** One of this browser's votes: its title, how voters get in, and where it stands on the hub. */
const VoteCard = ({ election }: { election: StoredElection }) => {
  const { hubUrl, sdk } = useHub()
  // The state is the hub's; a hub that does not answer leaves the card without a tag.
  const q = useQuery({
    queryKey: [hubUrl, 'election', election.electionId],
    queryFn: ({ signal }) => sdk.api.elections.get(election.electionId, { signal }),
    refetchInterval: (query) => (query.state.data?.state === 'finished' || query.state.data?.state === 'failed' || query.state.error ? false : POLL_MS * 2),
    retry: false,
  })
  const access = ACCESS[election.access]
  const over = q.data !== undefined && q.data.state !== 'ready' && q.data.state !== 'key_ceremony'
  return (
    <RouterLink to={`/manage/${election.electionId}`} data-testid='vote-card'>
      <Flex
        align='center'
        gap={4}
        bg='bg.panel'
        border='1px solid'
        borderColor='border'
        borderRadius='lg'
        p={4}
        transition='border-color 0.15s ease'
        _hover={{ borderColor: 'border.emphasized' }}
      >
        <Box minW={0} flex='1'>
          <Flex align='center' gap={2} wrap='wrap' mb={1}>
            <Text fontWeight='bold' overflowWrap='anywhere'>
              {election.title || 'Untitled vote'}
            </Text>
            {q.data && <StateBadge state={q.data.state} />}
            {election.pendingMetadata && (
              <Tag.Root colorPalette='orange' size='sm'>
                <Tag.Label>Description not stored</Tag.Label>
              </Tag.Root>
            )}
          </Flex>
          <Flex align='flex-start' gap={1.5} fontSize='sm' color='fg.muted'>
            <Box mt='3px' flexShrink={0} aria-hidden>
              {access.icon}
            </Box>
            <Text>
              {access.label}
              {q.data ? ` · ${q.data.voterCount} voted` : ''}
              {over ? '' : ` · ends ${localTime(election.end)}`}
            </Text>
          </Flex>
        </Box>
        <Box color='fg.subtle' aria-hidden>
          <LuChevronRight />
        </Box>
      </Flex>
    </RouterLink>
  )
}

const HomePage = () => {
  const { hubUrl } = useHub()
  const info = useInfo()
  const { elections } = useStoredElections()
  const mine = electionsOfHub(elections, hubUrl)

  return (
    <Grid gap={8} templateColumns='minmax(0, 1fr)' maxW='960px' mx='auto'>
      <PageHeader
        title='My votes'
        subtitle='The votes this browser created. It holds their keys, so only this browser can share and close them.'
        actions={
          <Button asChild>
            <RouterLink to='/new'>
              <LuPlus /> New vote
            </RouterLink>
          </Button>
        }
      />

      {info.isError && <QueryError error={info.error} onRetry={() => void info.refetch()} />}

      {mine.length === 0 ? (
        <Box bg='bg.panel' border='1px solid' borderColor='border' borderRadius='lg'>
          <EmptyState icon={LuVote} title='No votes yet' hint='Create one in a minute: write a question, add the options, and share the link.'>
            <Button asChild mt={2}>
              <RouterLink to='/new'>
                <LuPlus /> Create your first vote
              </RouterLink>
            </Button>
          </EmptyState>
        </Box>
      ) : (
        <Stack gap={3} data-testid='vote-list'>
          {mine.map((e) => (
            <VoteCard key={e.electionId} election={e} />
          ))}
        </Stack>
      )}

      <Box bg='bg.subtle' border='1px solid' borderColor='border' borderRadius='lg' p={{ base: 4, md: 6 }}>
        <Heading size='lg' mb={4}>
          How it works
        </Heading>
        <SimpleGrid columns={{ base: 1, md: 3 }} gap={6}>
          <Step icon={<LuPencilLine />} title='Write'>
            Ask one question per vote: single choice, multiple choice, a ranking or a list of yes/no statements, each option
            with its own description.
          </Step>
          <Step icon={<LuSend />} title='Share'>
            Hand out a private link per voter, send the links by e-mail, or post one open link for an informal poll. Voters can
            change their vote until it closes.
          </Step>
          <Step icon={<LuShieldCheck />} title='Count'>
            Each ballot is sealed on the voter’s device and carries a proof that it follows the rules. Independent guardians, the <Plain id='wardens'>wardens</Plain>, add them up without opening any, every voter gets
            a code to check that theirs arrived, and the result page checks the totals by itself.
          </Step>
        </SimpleGrid>
      </Box>
    </Grid>
  )
}

export default HomePage
