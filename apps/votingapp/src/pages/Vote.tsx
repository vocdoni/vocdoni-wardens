import { Box, Button, Flex, Heading, Skeleton, Stack, Text } from '@chakra-ui/react'
import { useQuery } from '@tanstack/react-query'
import { isId, type ElectionDetail } from '@vocdoni/wardens-sdk'
import { describeError, Notice, QueryError, RelativeTime, useHub } from '@vocdoni/wardens-ui'
import { useEffect, useState, type ReactNode } from 'react'
import { LuExternalLink } from 'react-icons/lu'
import { useLocation, useParams } from 'react-router'
import { useDescription, useElection } from '~api/hooks'
import { Plain } from '~components/help/Plain'
import { ResultsBlock } from '~components/results/ResultsBlock'
import { Ballot, type VoterKey } from '~components/voter/Ballot'
import { VoterShell } from '~components/voter/VoterShell'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { readGateUrl, voterGate } from '~config/gate'
import { HUB_REFUSED, hubQuery, readHubParam } from '~config/hubParam'
import { localTime } from '~lib/format'
import { DESCRIPTION_MISMATCH, shortName } from '~lib/results'
import { defaultHub } from '~sdk/defaultHub'
import { keyOfSeed } from '~sdk/signers'
import { useAnchor } from '~sdk/useAnchor'
import { loadOpenKey, saveOpenKey, seedFromFragment } from '~store/voter'

const linkKey = (electionId: string) => `wardens-votingapp.link.${electionId}`

/**
 * The key of a personal link. It is read once from the fragment, which is then dropped from the
 * address bar; the tab's session storage keeps it so a reload does not lose it.
 */
const takeLinkSeed = (electionId: string): { seed?: string; malformed: boolean } => {
  const hash = window.location.hash
  const fromLink = seedFromFragment(hash)
  let seed = fromLink
  try {
    if (fromLink) window.sessionStorage.setItem(linkKey(electionId), fromLink)
    else seed = seedFromFragment(window.sessionStorage.getItem(linkKey(electionId)) ?? '')
  } catch {
    // Without session storage the key lives for this page view only.
  }
  if (hash.length > 1) {
    window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)
  }
  return { seed, malformed: hash.length > 1 && !fromLink }
}

const Message = ({ title, children }: { title: string; children?: ReactNode }) => (
  <Box py={{ base: 6, md: 10 }} data-testid='voter-message'>
    <Heading as='h1' size='2xl' mb={3}>
      {title}
    </Heading>
    <Box color='fg.muted'>{children}</Box>
  </Box>
)

const Dot = ({ color }: { color: string }) => <Box as='span' boxSize='8px' borderRadius='full' bg={color} flexShrink={0} mt='7px' aria-hidden />

/** Where the vote stands, in one line under its title. */
const StatusLine = ({ election }: { election: ElectionDetail }) => {
  const { state } = election
  const [color, text]: [string, ReactNode] =
    state === 'key_ceremony'
      ? ['viz.warning', 'Getting ready. Voting opens in a moment.']
      : state === 'ready'
        ? [
            'viz.good',
            <>
              Voting is open. It closes <RelativeTime value={election.end} /> ({localTime(election.end)}).
            </>,
          ]
        : state === 'finished'
          ? ['viz.neutral', 'Voting has ended. The result is below.']
          : state === 'failed'
            ? ['viz.critical', 'This vote failed and has no result.']
            : ['viz.s1', 'Voting has closed. The result is being counted.']
  return (
    <Flex gap={2} align='flex-start' fontSize='sm' color='fg.muted' data-testid='status-line' data-state={state}>
      <Dot color={color} />
      <Text>{text}</Text>
    </Flex>
  )
}

const VotePage = () => {
  // Stored ids and query keys are bare lowercase hex; a URL may carry 0x or uppercase.
  const electionId = (useParams().electionId ?? '').trim().toLowerCase().replace(/^0x/, '')
  const valid = isId(electionId)
  const { app, hubUrl, hubs, setHubUrl } = useHub()
  const { search } = useLocation()
  const [link] = useState(() => takeLinkSeed(electionId))
  const hubParam = readHubParam(search, [...hubs.map((h) => h.url), defaultHub()], hubUrl)
  const switchTo = hubParam.status === 'switch' ? hubParam.url : undefined
  useEffect(() => {
    if (switchTo) setHubUrl(switchTo)
  }, [switchTo, setHubUrl])

  const usable = valid && hubParam.status === 'current'
  const electionQ = useElection(usable ? electionId : undefined)
  const descriptionQ = useDescription(usable ? electionId : undefined)
  const { anchor, status: anchorStatus } = useAnchor()
  const election = electionQ.data
  const description = descriptionQ.data
  const doc = description?.status === 'ok' ? description.doc : undefined
  const access = doc?.metadata.access
  const explorer = explorerLinks(readExplorerUrl(), hubQuery(hubUrl, defaultHub()))

  // The voter of a link: its key's id. An open vote's key is this browser's, or a private link's.
  const seed = link.seed
  const keyQ = useQuery({
    queryKey: ['voter-key', seed],
    queryFn: () => keyOfSeed(seed as string),
    enabled: Boolean(seed) && usable,
    staleTime: Infinity,
    retry: false,
  })

  // A private link brings an open vote's key to another browser: it becomes that browser's key.
  const linkedKey = access === 'open' ? keyQ.data : undefined
  useEffect(() => {
    if (linkedKey && loadOpenKey(window.localStorage, hubUrl, electionId)?.voterId !== linkedKey.voterId) {
      saveOpenKey(window.localStorage, hubUrl, electionId, linkedKey)
    }
  }, [linkedKey, hubUrl, electionId])

  if (hubParam.status === 'refused') {
    return (
      <VoterShell>
        <Message title={HUB_REFUSED}>
          <Text>Ask the organizer for a link made on this site.</Text>
        </Message>
      </VoterShell>
    )
  }
  if (!valid) {
    return (
      <VoterShell>
        <Message title='This link is not complete'>
          <Text>Open the link again exactly as you received it.</Text>
        </Message>
      </VoterShell>
    )
  }
  if (electionQ.isError) {
    return (
      <VoterShell>
        {describeError(electionQ.error, hubUrl, app.noun).notFound ? (
          <Message title='This vote was not found'>
            <Text>It may have been removed, or the link may belong to another site.</Text>
          </Message>
        ) : (
          <QueryError error={electionQ.error} onRetry={() => void electionQ.refetch()} />
        )}
      </VoterShell>
    )
  }
  if (!election || descriptionQ.isLoading || switchTo) {
    return (
      <VoterShell>
        <Stack gap={4} aria-busy='true' aria-label='Loading the vote'>
          <Skeleton height='40px' width='70%' />
          <Skeleton height='20px' width='50%' />
          <Skeleton height='220px' />
        </Stack>
      </VoterShell>
    )
  }

  const body = (): ReactNode => {
    if (descriptionQ.isError) return <QueryError error={descriptionQ.error} onRetry={() => void descriptionQ.refetch()} />
    if (election.state === 'finished' || election.state === 'failed' || election.state === 'closing' || election.state === 'tallying') {
      return (
        <Box>
          <Heading as='h2' size='xl' mb={4}>
            Results
          </Heading>
          <ResultsBlock election={election} description={description} />
        </Box>
      )
    }
    if (!doc) {
      return description?.status === 'mismatch' ? (
        <Notice status='warning' title={DESCRIPTION_MISMATCH}>
          This app cannot show its ballot, so you cannot vote in it from here.
        </Notice>
      ) : (
        <Notice status='info' title='This vote has no description yet'>
          The organizer has not finished setting it up. This page checks again every few seconds.
        </Notice>
      )
    }
    if (election.state === 'key_ceremony') {
      return (
        <Notice status='info' title='Voting has not opened yet'>
          This vote is <Plain id='setup'>getting ready</Plain>. It usually takes less than a minute. This page opens the ballot
          as soon as it is done.
        </Notice>
      )
    }
    if (anchorStatus === 'loading') return <Skeleton height='220px' />
    if (!anchor) {
      return (
        <Notice status='warning' title='This site cannot check this vote'>
          It has no <Plain id='trusted-list'>list of trusted guardians</Plain>, so it will not send a ballot. Ask the organizer.
        </Notice>
      )
    }

    let voter: VoterKey
    if (access === 'open') {
      const gate = voterGate(doc.metadata.gate, readGateUrl(), window.location.protocol)
      if ('refusal' in gate) return <Notice status='warning'>{gate.refusal}</Notice>
      if (seed && keyQ.isLoading) return <Skeleton height='220px' />
      voter = { mode: 'open', gateUrl: gate.url, voterId: linkedKey?.voterId ?? loadOpenKey(window.localStorage, hubUrl, electionId)?.voterId }
    } else {
      if (!seed) {
        return (
          <Notice status='info' title={link.malformed ? 'Your link is not complete' : 'Open your personal link to vote'}>
            {access === 'email'
              ? 'Each voter received a link by e-mail. Open the vote from the link in your invitation.'
              : 'Each voter has a personal link from the organizer. Open the vote from yours.'}{' '}
            The link must be whole, including everything after the # sign.
          </Notice>
        )
      }
      if (keyQ.isLoading) return <Skeleton height='220px' />
      if (!keyQ.data) return <Notice status='error'>Your link could not be read. Open it again exactly as you received it.</Notice>
      voter = { mode: 'link', seed, voterId: keyQ.data.voterId }
    }
    // Keyed by the link, not by the voter id: an open vote's id appears with the first ballot,
    // and a remount then would drop the summary of what was just sent.
    return <Ballot key={`${electionId}-${seed ?? 'open'}`} election={election} doc={doc} anchor={anchor} voter={voter} />
  }

  return (
    <VoterShell>
      <Box as='header' mb={8} pb={6} borderBottom='1px solid' borderColor='border'>
        <Heading as='h1' size='3xl' overflowWrap='anywhere' mb={3} data-testid='vote-title'>
          {doc ? doc.metadata.title : shortName(electionId)}
        </Heading>
        <StatusLine election={election} />
        {doc?.metadata.description && (
          <Text mt={4} whiteSpace='pre-wrap' overflowWrap='anywhere' data-testid='vote-description'>
            {doc.metadata.description}
          </Text>
        )}
        {access === 'open' && election.state === 'ready' && (
          <Text mt={4} fontSize='sm' color='fg.muted'>
            This is an open vote: anyone with the link can take part. Your device passes a short{' '}
            <Plain id='robot-check'>robot check</Plain> by itself when you vote; you have nothing to do.
          </Text>
        )}
      </Box>
      {body()}
      <Box mt={10}>
        <Button asChild size='sm' variant='ghost' color='fg.muted'>
          <a href={explorer.election(electionId)} target='_blank' rel='noreferrer'>
            See this vote on the public explorer <LuExternalLink />
          </a>
        </Button>
      </Box>
    </VoterShell>
  )
}

export default VotePage
