import { Button, Flex, Grid, SimpleGrid, Skeleton, Stack, Text } from '@chakra-ui/react'
import { useQueryClient } from '@tanstack/react-query'
import { isId } from '@vocdoni/wardens-sdk'
import { useState } from 'react'
import { LuExternalLink, LuLock, LuTrash2 } from 'react-icons/lu'
import { Link as RouterLink, useNavigate, useParams } from 'react-router'
import { actionErrorText } from '~api/actionErrors'
import { describeError } from '~api/errors'
import { useElection } from '~api/hooks'
import { ResultPanel } from '~components/election/ResultPanel'
import { VotersPanel } from '~components/election/VotersPanel'
import { TrustBlock } from '~components/hub/TrustBlock'
import { EmptyState } from '~components/shared/EmptyState'
import { HashDisplay } from '~components/shared/HashDisplay'
import { HubReported, Notice, QueryError } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { StatTile } from '~components/shared/StatTile'
import { ElectionStateTag, ModeTag, stateLabel } from '~components/shared/Tags'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { useHub } from '~contexts/HubContext'
import { withSigningSdk } from '~sdk/signers'
import { findElection } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'
import { count, plural, utc } from '~utils/format'

const Missing = ({ reason }: { reason: string }) => (
  <EmptyState title='Not one of this browser’s elections' hint={reason}>
    <Button asChild size='sm' variant='outline' mt={2}>
      <RouterLink to='/'>My elections</RouterLink>
    </Button>
  </EmptyState>
)

const ElectionPage = () => {
  // Stored ids and query keys are bare lowercase hex; a URL may carry 0x or uppercase.
  const electionId = (useParams().electionId ?? '').trim().toLowerCase().replace(/^0x/, '')
  const { hubUrl, trust } = useHub()
  const { elections, forget } = useStoredElections()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const valid = isId(electionId)
  const stored = valid ? findElection(elections, hubUrl, electionId) : undefined
  const q = useElection(stored ? electionId : undefined)
  const explorer = explorerLinks(readExplorerUrl())
  const [closing, setClosing] = useState(false)
  const [closeError, setCloseError] = useState<string>()

  if (!valid) return <Missing reason='An election id is 64 hexadecimal characters.' />
  if (!stored) {
    return (
      <Missing reason='This browser did not create this election on this hub, so it holds no key for it. It may still be on the explorer.' />
    )
  }

  const anchor = trust.resolved.status === 'ready' ? trust.resolved : undefined
  const election = q.data
  const state = election?.state
  const open = state === 'ready'
  const over = state === 'finished' || state === 'failed'

  const close = async () => {
    if (!anchor) return
    setClosing(true)
    setCloseError(undefined)
    try {
      await withSigningSdk(hubUrl, anchor, stored.organizer.seed, (sdk) => sdk.closeElection(electionId))
      await queryClient.invalidateQueries({ queryKey: [hubUrl, 'election', electionId] })
    } catch (err) {
      setCloseError(actionErrorText(err))
    } finally {
      setClosing(false)
    }
  }

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title={stored.title || 'Untitled election'}
        badges={
          election && (
            <>
              <ElectionStateTag state={election.state} failure={election.failure} />
              <ModeTag verified={election.verified} />
            </>
          )
        }
        subtitle={<HashDisplay value={electionId} full copyLabel='Election id' fontSize='sm' />}
        actions={
          <>
            <Button asChild size='sm' variant='outline'>
              <a href={explorer.election(electionId)} target='_blank' rel='noreferrer'>
                Open in the explorer <LuExternalLink />
              </a>
            </Button>
            <Button
              size='sm'
              variant='ghost'
              colorPalette='red'
              onClick={() => {
                forget(hubUrl, stored.electionId)
                navigate('/')
              }}
              title='Forgets the election and its keys in this browser. The election itself stays on the hub.'
            >
              <LuTrash2 /> Forget
            </Button>
          </>
        }
      />

      {q.isError ? (
        describeError(q.error, hubUrl).notFound ? (
          <Notice status='warning' title='The hub does not know this election'>
            It was created from this browser, but the hub at {hubUrl} does not list it. The hub may have been reset.
          </Notice>
        ) : (
          <QueryError error={q.error} onRetry={() => void q.refetch()} />
        )
      ) : !election ? (
        <Stack gap={4} aria-busy='true' aria-label='Loading election'>
          <Skeleton height='80px' />
          <Skeleton height='260px' />
        </Stack>
      ) : (
        <>
          <SimpleGrid columns={{ base: 2, md: 3, xl: 6 }} gap={3} aria-label='Election figures'>
            <StatTile label='State' value={stateLabel(election.state)} help='Reported by the hub' />
            <StatTile label='Ballots logged' value={count(election.ballotCount)} help='Revotes included' />
            <StatTile label='Batches' value={count(election.batchCount)} />
            <StatTile label='Voters who voted' value={count(election.voterCount)} />
            <StatTile label='Committee' value={`${election.nu} wardens`} help={`θ ${election.theta}, q ${election.quorumQ}`} />
            <StatTile label='Voting ends' value={<Text fontSize='sm'>{utc(election.end)}</Text>} />
          </SimpleGrid>

          {state === 'key_ceremony' && (
            <Notice status='info' title='The wardens are running the key ceremony'>
              Voting opens when the key set is ready. This page polls the hub every few seconds.
            </Notice>
          )}
          {state === 'failed' && (
            <Notice status='error' title='The election failed'>
              The hub reports {election.failure ?? 'a failure'}. No result will be published.
            </Notice>
          )}

          <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 2fr) minmax(0, 1fr)' }} alignItems='start'>
            <Stack gap={6}>
              <VotersPanel stored={stored} state={state} anchor={anchor} />
              {(over || state === 'closing' || state === 'tallying') && <ResultPanel stored={stored} />}
            </Stack>

            <Stack gap={6}>
              <PageSection title='Organizer' subtitle='This browser holds the organizer key of this election.'>
                <Stack gap={3}>
                  <Text fontSize='sm' color='fg.muted'>
                    Closing ends voting now instead of at {utc(stored.end)}. The wardens then publish their partial
                    sums and the hub computes the result.
                  </Text>
                  <Flex gap={2} align='center' wrap='wrap'>
                    <Button size='sm' onClick={() => void close()} disabled={!open || !anchor || closing} loading={closing}>
                      <LuLock /> Close voting
                    </Button>
                    {!open && !over && state && (
                      <Text fontSize='xs' color='fg.muted'>
                        Available while voting is open.
                      </Text>
                    )}
                  </Flex>
                  {closeError && (
                    <Notice status='error' title='Voting was not closed'>
                      {closeError}
                    </Notice>
                  )}
                  <HubReported>Election state and counts are reported by the hub</HubReported>
                </Stack>
              </PageSection>

              <PageSection title='Ballot' subtitle={`${plural(stored.numFields, 'field')}, each 0 to ${stored.maxValue}.`}>
                <Stack as='ol' gap={1} pl={5} m={0}>
                  {stored.fieldNames.map((name, i) => (
                    <Text as='li' key={i} fontSize='sm'>
                      {name}
                    </Text>
                  ))}
                </Stack>
              </PageSection>

              <TrustBlock />
            </Stack>
          </Grid>
        </>
      )}
    </Grid>
  )
}

export default ElectionPage
