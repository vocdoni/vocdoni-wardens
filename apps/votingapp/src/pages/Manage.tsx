import { Box, Button, Dialog, Flex, Grid, Heading, Portal, SimpleGrid, Skeleton, Stack, Text } from '@chakra-ui/react'
import { useQueryClient } from '@tanstack/react-query'
import { isId } from '@vocdoni/wardens-sdk'
import {
  count,
  describeError,
  EmptyState,
  Notice,
  PageHeader,
  PageSection,
  QueryError,
  RelativeTime,
  StatTile,
  useHub,
} from '@vocdoni/wardens-ui'
import { useState } from 'react'
import { LuExternalLink, LuLock, LuTrash2 } from 'react-icons/lu'
import { Link as RouterLink, useNavigate, useParams } from 'react-router'
import { actionErrorText } from '~api/actionErrors'
import { useDescription, useElection } from '~api/hooks'
import { Detail, Plain, StateBadge } from '~components/help/Plain'
import { TrustBlock } from '~components/hub/TrustBlock'
import { SharePanel } from '~components/manage/SharePanel'
import { ResultsBlock } from '~components/results/ResultsBlock'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { hubQuery } from '~config/hubParam'
import { committeeText, localTime, notVotedText } from '~lib/format'
import { ruleText } from '~lib/answers'
import { DESCRIPTION_MISMATCH, shortName } from '~lib/results'
import { DESCRIPTION_NOT_STORED, retryDescription, shareState } from '~lib/sharing'
import { defaultHub } from '~sdk/defaultHub'
import { withSigningSdk } from '~sdk/signers'
import { useAnchor } from '~sdk/useAnchor'
import { findElection } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'

const ACCESS = { links: 'Personal links', email: 'E-mail invitations', open: 'Open link' } as const

const Missing = ({ reason }: { reason: string }) => (
  <EmptyState title='Not one of this browser’s votes' hint={reason}>
    <Button asChild size='sm' variant='outline' mt={2}>
      <RouterLink to='/'>My votes</RouterLink>
    </Button>
  </EmptyState>
)

const ManagePage = () => {
  // Stored ids and query keys are bare lowercase hex; a URL may carry 0x or uppercase.
  const electionId = (useParams().electionId ?? '').trim().toLowerCase().replace(/^0x/, '')
  const { app, hubUrl } = useHub()
  const { elections, forget, update } = useStoredElections()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const valid = isId(electionId)
  const stored = valid ? findElection(elections, hubUrl, electionId) : undefined
  const q = useElection(stored ? electionId : undefined)
  const descriptionQ = useDescription(stored ? electionId : undefined)
  const { anchor } = useAnchor()
  const [closing, setClosing] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const [closeError, setCloseError] = useState<string>()
  const [uploading, setUploading] = useState(false)
  const [uploadError, setUploadError] = useState<string>()

  if (!valid) return <Missing reason='A vote’s address has 64 letters and digits.' />
  if (!stored) {
    return <Missing reason='This browser did not create this vote on this voting service, so it holds no key for it. It may still be on the explorer.' />
  }

  const explorer = explorerLinks(readExplorerUrl(), hubQuery(hubUrl, defaultHub()))
  const election = q.data
  const state = election?.state
  const description = descriptionQ.data
  const doc = description?.status === 'ok' ? description.doc : undefined
  const share = shareState(stored, state)
  const over = state === 'finished' || state === 'failed' || state === 'closing' || state === 'tallying'

  const close = async () => {
    if (!anchor) return
    setConfirm(false)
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

  const upload = async () => {
    if (!anchor) return
    setUploading(true)
    setUploadError(undefined)
    try {
      const result = await withSigningSdk(hubUrl, anchor, stored.organizer.seed, (sdk) =>
        retryDescription(stored, (id, bytes) => sdk.organizer.uploadMetadata(id, bytes))
      )
      if (result.stored) {
        update(hubUrl, electionId, () => result.election)
        await queryClient.invalidateQueries({ queryKey: [hubUrl, 'description', electionId] })
      } else {
        setUploadError('The voting service did not take it. Try again in a moment.')
      }
    } catch (err) {
      setUploadError(actionErrorText(err))
    } finally {
      setUploading(false)
    }
  }

  const revotes = election ? Math.max(0, election.ballotCount - election.voterCount) : 0
  const eligibility = election?.params.eligibility
  const notVoted = election && eligibility?.type === 'census' ? notVotedText(election.voterCount, eligibility.size) : undefined

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title={description?.status === 'mismatch' ? shortName(electionId) : doc?.metadata.title || stored.title || shortName(electionId)}
        badges={election && <StateBadge state={election.state} />}
        subtitle={
          <Text as='span'>
            {ACCESS[stored.access]}.{' '}
            {state === 'ready' ? (
              <>
                Voting closes <RelativeTime value={stored.end} /> ({localTime(stored.end)}).
              </>
            ) : over ? (
              'Voting is over.'
            ) : (
              `Voting is planned to end on ${localTime(stored.end)}.`
            )}
          </Text>
        }
      />

      {/* Under the header, not in it: beside a long title the header's action slot squeezes a phone's width. */}
      <Flex gap={2} wrap='wrap' mt={-6}>
            <Button asChild size='sm' variant='outline'>
              <a href={explorer.election(electionId)} target='_blank' rel='noreferrer'>
                See it on the explorer <LuExternalLink />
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
              title='Removes the vote and its keys from this browser. The vote itself stays on the voting service.'
            >
              <LuTrash2 /> Forget
            </Button>
          </Flex>

      {stored.pendingMetadata && (
        <Notice
          status='warning'
          title={DESCRIPTION_NOT_STORED}
          action={
            <Button size='sm' onClick={() => void upload()} loading={uploading} disabled={!anchor} flexShrink={0} data-testid='retry-description'>
              Try again
            </Button>
          }
        >
          The vote exists, but the voting service did not take its title and questions. Until it does, voters cannot see the ballot.
          {uploadError && <Text mt={1}>{uploadError}</Text>}
        </Notice>
      )}
      {description?.status === 'mismatch' && <Notice status='warning'>{DESCRIPTION_MISMATCH}</Notice>}

      {q.isError ? (
        describeError(q.error, hubUrl, app.noun).notFound ? (
          <Notice status='warning' title='The voting service does not know this vote'>
            It was created from this browser, but the service does not list it. A test network can be reset at any time.
          </Notice>
        ) : (
          <QueryError error={q.error} onRetry={() => void q.refetch()} />
        )
      ) : !election ? (
        <Stack gap={4} aria-busy='true' aria-label='Loading the vote'>
          <Skeleton height='80px' />
          <Skeleton height='260px' />
        </Stack>
      ) : (
        <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 2fr) minmax(0, 1fr)' }} alignItems='start'>
          <Stack gap={6}>
            {over && (
              <PageSection title='Results'>
                <ResultsBlock election={election} description={description} />
              </PageSection>
            )}
            <SharePanel stored={stored} share={share} anchor={anchor} doc={doc} />
          </Stack>

          <Stack gap={6}>
            <SimpleGrid columns={2} gap={3} aria-label='Participation'>
              <StatTile
                label='Voted'
                value={
                  <Text as='span' fontFamily='mono' data-testid='voted-count'>
                    {count(election.voterCount)}
                    {eligibility?.type === 'census' && (
                      <Text as='span' color='fg.muted' fontWeight='normal'>
                        {' '}
                        of {count(eligibility.size)}
                      </Text>
                    )}
                  </Text>
                }
                help={eligibility?.type === 'csp' ? `Up to ${count(eligibility.maxVoters)} may take part` : 'Voters who sent a ballot'}
              />
              <StatTile
                label='Changed votes'
                value={
                  <Text as='span' fontFamily='mono' data-testid='revote-count'>
                    {count(revotes)}
                  </Text>
                }
                help='Only the last vote of each voter counts'
              />
            </SimpleGrid>

            {!over && (
              <PageSection title='Close voting'>
                <Stack gap={3}>
                  <Text fontSize='sm' color='fg.muted'>
                    Voting closes by itself on {localTime(stored.end)}. You can close it now instead: the{' '}
                    <Plain id='wardens'>wardens</Plain> then count and the result is published.
                  </Text>
                  <Box>
                    <Button size='sm' variant='outline' onClick={() => setConfirm(true)} disabled={state !== 'ready' || !anchor || closing} loading={closing} data-testid='close-voting'>
                      <LuLock /> Close voting now
                    </Button>
                  </Box>
                  {state === 'key_ceremony' && (
                    <Text fontSize='xs' color='fg.muted'>
                      Available once voting has opened.
                    </Text>
                  )}
                  {closeError && (
                    <Notice status='error' title='Voting was not closed'>
                      {closeError}
                    </Notice>
                  )}
                </Stack>
              </PageSection>
            )}

            {doc && (
              <PageSection title='Ballot'>
                <Stack gap={4}>
                  {doc.metadata.questions.map((question, i) => (
                    <Box key={i}>
                      <Heading as='h3' size='sm' fontFamily='body' fontWeight='bold' overflowWrap='anywhere'>
                        {question.title}
                      </Heading>
                      <Text fontSize='xs' color='fg.muted' mb={1}>
                        {question.type === 'single' ? 'Single choice' : question.type === 'multiple' ? `Multiple choice: ${ruleText(question).toLowerCase().replace(/\.$/, '')}` : 'Ranking'}
                        {question.blank ? ', with a blank vote' : ''}
                      </Text>
                      <Text fontSize='sm' color='fg.muted' overflowWrap='anywhere'>
                        {question.options.map((o) => o.title).join(' · ')}
                      </Text>
                    </Box>
                  ))}
                </Stack>
              </PageSection>
            )}

            <Text fontSize='sm' color='fg.muted' data-testid='committee-summary'>
              <Plain id='wardens'>{committeeText(election.theta, election.nu)}</Plain>.
            </Text>
            <Detail summary='Advanced: the wardens this site trusts'>
              <TrustBlock />
            </Detail>
          </Stack>
        </Grid>
      )}

      <Dialog.Root open={confirm} onOpenChange={(e) => setConfirm(e.open)} role='alertdialog' placement='center'>
        <Portal>
          <Dialog.Backdrop />
          <Dialog.Positioner>
            <Dialog.Content>
              <Dialog.Header>
                <Dialog.Title>Close voting now?</Dialog.Title>
              </Dialog.Header>
              <Dialog.Body>
                <Text>
                  Nobody will be able to vote or change their vote in “{stored.title}” after this. The result is then counted and
                  published. This cannot be undone.
                </Text>
                {notVoted && (
                  <Text fontWeight='medium' mt={3} data-testid='close-not-voted'>
                    {notVoted}
                  </Text>
                )}
              </Dialog.Body>
              <Dialog.Footer>
                <Button variant='ghost' onClick={() => setConfirm(false)}>
                  Cancel
                </Button>
                <Button colorPalette='red' onClick={() => void close()} data-testid='confirm-close'>
                  Close voting
                </Button>
              </Dialog.Footer>
            </Dialog.Content>
          </Dialog.Positioner>
        </Portal>
      </Dialog.Root>
    </Grid>
  )
}

export default ManagePage
