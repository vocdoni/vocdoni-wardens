import { Box, Button, Flex, Grid, Heading, SimpleGrid, Stack, Table, Text } from '@chakra-ui/react'
import { GlossaryList, HowItWorks, PageHeader, PageSection, Term } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import type { IconType } from 'react-icons'
import {
  LuCircleCheck,
  LuCircleX,
  LuFilePen,
  LuFileCheck,
  LuKeyRound,
  LuLock,
  LuLockOpen,
  LuSearchCheck,
  LuSigma,
} from 'react-icons/lu'
import { Link as RouterLink } from 'react-router'
import { LAYOUT_NAMES } from '~election/present'

const Stage = ({ n, icon: Icon, title, children }: { n: number; icon: IconType; title: string; children: ReactNode }) => (
  <Flex as='li' gap={4} align='flex-start' data-testid='walk-step'>
    <Flex direction='column' align='center' flexShrink={0}>
      <Flex boxSize='44px' borderRadius='full' border='1.5px solid' borderColor='fg' align='center' justify='center' fontSize='20px' aria-hidden>
        <Icon />
      </Flex>
    </Flex>
    <Box pb={2}>
      <Text fontWeight='bold'>
        <Text as='span' fontFamily='mono' color='fg.muted' mr={2}>
          {n}
        </Text>
        {title}
      </Text>
      <Text fontSize='sm' color='fg.muted' mt={1} maxW='2xl'>
        {children}
      </Text>
    </Box>
  </Flex>
)

const Point = ({ ok, children }: { ok: boolean; children: ReactNode }) => (
  <Flex as='li' gap={2} align='flex-start'>
    <Box fontSize='18px' lineHeight={1} mt='2px' color={ok ? 'green.fg' : 'fg.muted'} flexShrink={0} aria-hidden>
      {ok ? <LuCircleCheck /> : <LuCircleX />}
    </Box>
    <Text fontSize='sm'>{children}</Text>
  </Flex>
)

const HowItWorksPage = () => (
  <Grid gap={6} templateColumns='minmax(0, 1fr)'>
    <PageHeader
      title='How it works'
      subtitle='A vote that stays secret and a count that anyone can check. No single party, not even the server, can read a ballot.'
    />

    <PageSection title='The path of a vote'>
      <HowItWorks />
    </PageSection>

    <PageSection title='One election, step by step' subtitle='What happens from the day an election is created to the day anyone can check it.'>
      <Stack as='ol' gap={4} listStyleType='none' m={0} p={0} data-testid='walkthrough'>
        <Stage n={1} icon={LuFilePen} title='The organizer creates the election'>
          The organizer writes the questions, fixes who can vote (a <Term id='census'>census</Term>, or a{' '}
          <Term id='csp'>credential service</Term>) and names the <Term id='warden'>wardens</Term> that will guard it:
          the <Term id='committee'>committee</Term>. All of this is signed and can never change. The election&rsquo;s id is
          a fingerprint of it.
        </Stage>
        <Stage n={2} icon={LuKeyRound} title='The wardens prepare'>
          In the <Term id='key-ceremony'>key ceremony</Term> every warden makes a fresh key just for this election.
          Voting opens only when all of them are ready.
        </Stage>
        <Stage n={3} icon={LuLock} title='People vote'>
          A voter&rsquo;s device seals the ballot and splits it into shares, one per warden. The <Term id='hub'>hub</Term>{' '}
          writes the sealed ballot into a public log, in <Term id='batch'>batches</Term>, once a{' '}
          <Term id='quorum'>quorum</Term> of wardens has signed that they stored it. The voter gets a{' '}
          <Term id='receipt'>verification code</Term>. A voter can <Term id='revote'>vote again</Term>: only the latest
          ballot counts.
        </Stage>
        <Stage n={4} icon={LuSigma} title='The wardens count without opening ballots'>
          When voting closes, each warden adds up its shares of all counted ballots and publishes that one number, its{' '}
          <Term id='partial-sum'>partial sum</Term>. When enough wardens have done so (the <Term id='threshold'>threshold</Term>),
          the pieces combine into the <Term id='tally'>totals</Term>. No single ballot is ever opened.
        </Stage>
        <Stage n={5} icon={LuLockOpen} title='The results are published'>
          The totals appear on the election&rsquo;s page with the turnout, the wardens that took part and the whole log.
        </Stage>
        <Stage n={6} icon={LuSearchCheck} title='Anyone checks'>
          Your browser can download the log and redo the count. A voter can paste their code to see that their own ballot
          was logged and counted, without showing how they voted.
        </Stage>
      </Stack>
    </PageSection>

    <PageSection title='What this explorer can and cannot prove'>
      <SimpleGrid columns={{ base: 1, md: 2 }} gap={6}>
        <Box data-testid='can-prove'>
          <Heading as='h3' size='sm' mb={3}>
            After a check in your browser, you know
          </Heading>
          <Stack as='ul' gap={2} listStyleType='none' m={0} p={0}>
            <Point ok>The totals are the sum of the counted ballots in the log the hub served.</Point>
            <Point ok>Every counted ballot came from a voter who was allowed to vote, once each.</Point>
            <Point ok>
              The wardens that signed are the ones on your <Term id='trusted-wardens'>trusted wardens list</Term>, not ones
              the hub made up.
            </Point>
            <Point ok>With a verification code: that one ballot was logged, and whether it was counted.</Point>
          </Stack>
        </Box>
        <Box data-testid='cannot-prove'>
          <Heading as='h3' size='sm' mb={3}>
            What no page here can tell you
          </Heading>
          <Stack as='ul' gap={2} listStyleType='none' m={0} p={0}>
            <Point ok={false}>How anyone voted. Nobody can see that, by design.</Point>
            <Point ok={false}>
              That what you read before a check is true. Pages show what the hub reports, and a hub can show anything.
            </Point>
            <Point ok={false}>That a ballot the hub never accepted should have been accepted.</Point>
            <Point ok={false}>
              Anything, if you gave no trusted wardens list: the check is then only a{' '}
              <Term id='self-consistency'>self-consistency check</Term> of the hub against itself.
            </Point>
            <Point ok={false}>
              That the wardens are honest. Privacy holds as long as fewer than the threshold work together against it.
            </Point>
          </Stack>
        </Box>
      </SimpleGrid>
    </PageSection>

    <PageSection title='Ballots and how results read' subtitle='Every ballot proves it follows the rules. An election has one of four layouts.'>
      <Text fontSize='sm' mb={4} maxW='3xl'>
        Each ballot carries a proof that it follows the <Term id='ballot-rules'>ballot rules</Term>, without showing the
        vote: a ballot that breaks them is refused, so a cheating voter cannot change the totals. The hub and every warden
        check each proof, and your browser can check them all again.
      </Text>
      <Table.ScrollArea>
        <Table.Root size='md' variant='outline' minW='560px' css={{ '& td': { whiteSpace: 'normal', verticalAlign: 'top' } }} aria-label='Ballot layouts and how their results read' data-testid='layouts-table'>
          <Table.Header>
            <Table.Row>
              <Table.ColumnHeader>Layout</Table.ColumnHeader>
              <Table.ColumnHeader>A voter</Table.ColumnHeader>
              <Table.ColumnHeader>The result</Table.ColumnHeader>
            </Table.Row>
          </Table.Header>
          <Table.Body>
            <Table.Row>
              <Table.Cell fontWeight='bold'>{LAYOUT_NAMES.single}</Table.Cell>
              <Table.Cell>Picks one of 2 to 12 options, or a blank vote when the organizer offers one.</Table.Cell>
              <Table.Cell>Votes per option and blank votes, with their shares.</Table.Cell>
            </Table.Row>
            <Table.Row>
              <Table.Cell fontWeight='bold'>{LAYOUT_NAMES.multiple}</Table.Cell>
              <Table.Cell>Picks between a minimum and a maximum of the options.</Table.Cell>
              <Table.Cell>Votes per option, each as a share of the ballots. How many ballots picked none is not known.</Table.Cell>
            </Table.Row>
            <Table.Row>
              <Table.Cell fontWeight='bold'>{LAYOUT_NAMES.ranked}</Table.Cell>
              <Table.Cell>Puts every option in order.</Table.Cell>
              <Table.Cell>
                Points per option: first place gets one point fewer than the number of options, last gets 0 (a Borda count).
                Not an instant-runoff or a Condorcet result.
              </Table.Cell>
            </Table.Row>
            <Table.Row>
              <Table.Cell fontWeight='bold'>{LAYOUT_NAMES.yesno}</Table.Cell>
              <Table.Cell>Approves any of 2 to 64 statements.</Table.Cell>
              <Table.Cell>
                Per statement, how many approved it and how many counted ballots did not. A ballot does not tell a rejection
                from a blank, so the second number is never a count of &ldquo;no&rdquo; votes.
              </Table.Cell>
            </Table.Row>
          </Table.Body>
        </Table.Root>
      </Table.ScrollArea>
    </PageSection>

    <Flex gap={3} wrap='wrap'>
      <Button asChild>
        <RouterLink to='/elections'>Browse the elections</RouterLink>
      </Button>
      <Button asChild variant='outline'>
        <RouterLink to='/verify'>
          <LuFileCheck /> Check your vote
        </RouterLink>
      </Button>
    </Flex>

    <PageSection title='Words used on this site' subtitle='Anywhere you see a dotted underline, select the word to read what it means.' id='glossary'>
      <GlossaryList gridTemplateColumns={{ base: '1fr', md: 'repeat(2, 1fr)', xl: 'repeat(3, 1fr)' }} columnGap={8} />
    </PageSection>
  </Grid>
)

export default HowItWorksPage
