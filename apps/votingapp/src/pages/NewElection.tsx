import { Box, Button, Collapsible, Flex, Grid, Input, SimpleGrid, Stack, Text, Textarea } from '@chakra-ui/react'
import { bytesToHex, ElectionSubmissionError, type ElectionConfig } from '@vocdoni/wardens-sdk'
import { Notice, PageHeader, useHub, useInfo } from '@vocdoni/wardens-ui'
import { useState } from 'react'
import { LuChevronDown, LuPlus } from 'react-icons/lu'
import { useNavigate } from 'react-router'
import { actionErrorText } from '~api/actionErrors'
import { useGateConfig } from '~api/hooks'
import { AccessCards } from '~components/editor/AccessCards'
import { Field } from '~components/editor/Field'
import { Plain } from '~components/help/Plain'
import { committeeText, localTime } from '~lib/format'
import { QuestionEditor } from '~components/editor/QuestionEditor'
import { TrustBlock } from '~components/hub/TrustBlock'
import { gateOffer, readGateUrl } from '~config/gate'
import {
  checkDraft,
  draftToMetadata,
  initialDraft,
  int,
  MAX_EMAILS,
  MAX_LINK_VOTERS,
  MAX_QUESTIONS,
  newQuestion,
  parseEmails,
  toLocalInput,
  type Draft,
} from '~pages/draft'
import { newDemoKey, voterIdOf, withSigningSdk } from '~sdk/signers'
import { useAnchor } from '~sdk/useAnchor'
import type { StoredElection, StoredVoter } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'

const DURATIONS: [string, number][] = [
  ['1 hour', 3600_000],
  ['1 day', 86_400_000],
  ['1 week', 7 * 86_400_000],
]

const panel = { bg: 'bg.panel', border: '1px solid', borderColor: 'border', borderRadius: 'lg', p: { base: 4, md: 5 } } as const

const NewElectionPage = () => {
  const { hubUrl } = useHub()
  const info = useInfo()
  const { save } = useStoredElections()
  const navigate = useNavigate()
  const { anchor, status: anchorStatus } = useAnchor()
  const [draft, setDraft] = useState(() => initialDraft())
  const [defaultEnd] = useState(draft.end)
  const [stage, setStage] = useState<string>()
  const [error, setError] = useState<string>()
  // Problems are shown once the organizer tried to create: an empty form is not a list of errors.
  const [tried, setTried] = useState(false)

  const gateUrl = readGateUrl()
  const gateConfig = useGateConfig(gateUrl)
  const offer = gateOffer({ gateUrl, config: gateConfig, hubUrl, pageProtocol: window.location.protocol })

  const set = <K extends keyof Draft>(key: K, value: Draft[K]) => setDraft((d) => ({ ...d, [key]: value }))
  const text = (key: 'title' | 'description' | 'voterCount' | 'emails' | 'maxVoters' | 'nu' | 'theta' | 'quorumQ' | 'end') =>
    (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => set(key, e.target.value)

  const verifiedHub = info.data?.verified === true
  const problem = checkDraft(draft)
  const busy = stage !== undefined
  const emails = parseEmails(draft.emails)

  const create = async () => {
    setTried(true)
    if (problem || !anchor) return
    // The gate may have changed since the card was picked: a refused mode is never created.
    if ((draft.access === 'email' && offer.email) || (draft.access === 'open' && offer.open)) return
    setError(undefined)
    try {
      setStage('Making the keys')
      const organizer = await newDemoKey()
      const voters: StoredVoter[] = []
      if (draft.access !== 'open') {
        const addresses = draft.access === 'email' ? emails : Array.from({ length: int(draft.voterCount) }, () => undefined)
        for (const email of addresses) {
          const key = await newDemoKey()
          voters.push({ ...key, voterId: await voterIdOf(key.publicKey), ...(email ? { email } : {}) })
        }
      }
      const end = new Date(draft.end)
      const maxVoters = int(draft.maxVoters)
      const eligibility: ElectionConfig['eligibility'] =
        draft.access === 'open'
          ? { type: 'csp', cspPublicKey: gateConfig?.cspPublicKey ?? '', maxVoters }
          : { type: 'census', voters: voters.map((v) => ({ publicKey: v.publicKey })) }

      const record = (electionId: string, paramsHex: string, pending?: Uint8Array): StoredElection => ({
        hubUrl,
        electionId,
        paramsHex,
        title: draft.title.trim(),
        access: draft.access,
        createdAt: new Date().toISOString(),
        end: end.toISOString(),
        organizer,
        voters,
        ...(draft.access === 'open' ? { maxVoters } : {}),
        ...(pending ? { pendingMetadata: bytesToHex(pending) } : {}),
      })

      setStage('Creating the vote')
      let created
      try {
        created = await withSigningSdk(hubUrl, anchor, organizer.seed, (sdk) =>
          sdk.createElection({
            nu: int(draft.nu),
            theta: int(draft.theta),
            quorumQ: int(draft.quorumQ),
            end,
            eligibility,
            metadata: draftToMetadata(draft, gateUrl),
          })
        )
      } catch (err) {
        // The election may exist: keep its keys, so it can still be shared and closed from here.
        if (err instanceof ElectionSubmissionError && err.outcome === 'unknown') save(record(err.electionId, err.paramsHex))
        throw err
      }
      // The bytes are kept until the hub has them: the manage page retries the upload.
      save(record(created.electionId, created.paramsHex, created.metadataUploaded ? undefined : created.metadata))
      navigate(`/manage/${created.electionId}`)
    } catch (err) {
      setError(actionErrorText(err))
    } finally {
      setStage(undefined)
    }
  }

  return (
    <Box maxW='1120px' mx='auto'>
      <PageHeader title='New vote' subtitle='Write the questions, choose who can vote and share the link. Voters need no account.' />

      {verifiedHub && (
        <Box mb={6}>
          <Notice status='warning' title='This voting service only runs verified elections'>
            This app cannot create them. Pick another service in the menu at the top right.
          </Notice>
        </Box>
      )}

      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', lg: 'minmax(0, 1fr) 380px' }} alignItems='start'>
        <Stack gap={6}>
          <Stack gap={4} {...panel}>
            <Field label='Title' htmlFor='vote-title'>
              <Input id='vote-title' size='lg' placeholder='For example: Annual assembly 2027' value={draft.title} maxLength={120} onChange={text('title')} />
            </Field>
            <Field label='Description' htmlFor='vote-description' hint='Optional. Plain text: links and formatting are shown as written.'>
              <Textarea id='vote-description' rows={3} placeholder='What is this vote about?' value={draft.description} maxLength={4000} onChange={text('description')} />
            </Field>
          </Stack>

          {draft.questions.map((q, i) => (
            <QuestionEditor
              key={i}
              index={i}
              total={draft.questions.length}
              question={q}
              onChange={(next) => set('questions', draft.questions.map((x, n) => (n === i ? next : x)))}
              onRemove={draft.questions.length > 1 ? () => set('questions', draft.questions.filter((_, n) => n !== i)) : undefined}
            />
          ))}

          <Flex align='center' gap={3} wrap='wrap'>
            <Button
              variant='outline'
              disabled={draft.questions.length >= MAX_QUESTIONS}
              onClick={() => set('questions', [...draft.questions, newQuestion()])}
              data-testid='add-question'
            >
              <LuPlus /> Add a question
            </Button>
            <Text fontSize='sm' color='fg.muted'>
              {draft.questions.length >= MAX_QUESTIONS ? `A vote has at most ${MAX_QUESTIONS} questions.` : 'Voters answer all the questions in one ballot.'}
            </Text>
          </Flex>
        </Stack>

        {/* Sticky beside a long list of questions; it scrolls on its own when it is taller than the screen. */}
        <Stack gap={6} position={{ lg: 'sticky' }} top={{ lg: '88px' }} maxH={{ lg: 'calc(100dvh - 104px)' }} overflowY={{ lg: 'auto' }} p={{ lg: '2px' }}>
          <Stack gap={4} {...panel}>
            <Field label='Voting ends' htmlFor='vote-end' hint='You can also close voting earlier by hand.'>
              <Input id='vote-end' type='datetime-local' value={draft.end} onChange={text('end')} />
              {!Number.isNaN(Date.parse(draft.end)) && (
                <Text fontSize='sm' fontWeight='medium' mt={1.5} data-testid='end-note'>
                  {draft.end === defaultEnd
                    ? `Voting ends tomorrow at this time, ${localTime(draft.end)}, unless you change it here.`
                    : `Voting ends on ${localTime(draft.end)}.`}
                </Text>
              )}
            </Field>
            <Flex gap={2} wrap='wrap' mt={-2}>
              {DURATIONS.map(([label, ms]) => (
                <Button key={label} size='xs' variant='outline' onClick={() => set('end', toLocalInput(new Date(Date.now() + ms)))}>
                  In {label}
                </Button>
              ))}
            </Flex>
          </Stack>

          <Box {...panel}>
            <Text fontSize='sm' fontWeight='medium' mb={3}>
              Who can vote
            </Text>
            <AccessCards value={draft.access} offer={offer} onChange={(mode) => set('access', mode)}>
              {draft.access === 'links' && (
                <Field label='How many voters' htmlFor='voter-count' hint={`1 to ${MAX_LINK_VOTERS}. Each gets one link.`}>
                  <Input id='voter-count' inputMode='numeric' maxW='120px' fontFamily='mono' bg='bg.panel' value={draft.voterCount} onChange={text('voterCount')} />
                </Field>
              )}
              {draft.access === 'email' && (
                <Field
                  label='Voters’ e-mail addresses'
                  htmlFor='voter-emails'
                  hint={
                    <>
                      One per line, up to {MAX_EMAILS}.{' '}
                      <Text as='span' fontFamily='mono'>
                        {emails.length}
                      </Text>{' '}
                      so far. Nothing is sent yet: you send the invitations from the next page, about a minute after creating the vote.
                    </>
                  }
                >
                  <Textarea id='voter-emails' rows={4} bg='bg.panel' placeholder={'ana@example.org\nli@example.org'} value={draft.emails} onChange={text('emails')} />
                </Field>
              )}
              {draft.access === 'open' && (
                <Field label='Most people who may take part' htmlFor='max-voters' hint='Once this many have voted, nobody new can join. Set it a little above the size of your group.'>
                  <Input id='max-voters' inputMode='numeric' maxW='140px' fontFamily='mono' bg='bg.panel' value={draft.maxVoters} onChange={text('maxVoters')} />
                </Field>
              )}
            </AccessCards>
          </Box>

          <Collapsible.Root {...panel} lazyMount>
            <Collapsible.Trigger asChild>
              <Button variant='plain' size='sm' px={0} h='auto' w='full' justifyContent='space-between' data-testid='advanced'>
                Advanced: the wardens who guard this vote <LuChevronDown />
              </Button>
            </Collapsible.Trigger>
            <Collapsible.Content>
              <Stack gap={4} pt={4}>
                <Text fontSize='sm' color='fg.muted'>
                  <Plain id='wardens'>Wardens</Plain> are independent guardians who each hold a share of every sealed ballot
                  and count them together. These settings are right as they are for almost every vote: you can leave them
                  alone.
                  {info.data && (
                    <>
                      {' '}
                      <Text as='span' fontFamily='mono'>
                        {info.data.wardensConnected}
                      </Text>{' '}
                      wardens are connected now.
                    </>
                  )}
                </Text>
                <SimpleGrid columns={3} gap={3} alignItems='end'>
                  <Field label='Wardens' htmlFor='nu'>
                    <Input id='nu' inputMode='numeric' fontFamily='mono' value={draft.nu} onChange={text('nu')} />
                  </Field>
                  <Field label='Needed to open the totals' htmlFor='theta'>
                    <Input id='theta' inputMode='numeric' fontFamily='mono' value={draft.theta} onChange={text('theta')} />
                  </Field>
                  <Field label='Needed to store a ballot' htmlFor='quorum'>
                    <Input id='quorum' inputMode='numeric' fontFamily='mono' value={draft.quorumQ} onChange={text('quorumQ')} />
                  </Field>
                </SimpleGrid>
                <Text fontSize='sm' fontWeight='medium' data-testid='committee-summary'>
                  {committeeText(draft.theta.trim() || '?', draft.nu.trim() || '?')}.
                </Text>
                <Text fontSize='xs' color='fg.muted'>
                  The explorer shows this vote with the same words. Fewer wardens than{' '}
                  <Plain id='threshold'>“Needed to open the totals”</Plain> can open nothing.{' '}
                  <Plain id='quorum'>“Needed to store a ballot”</Plain> is how many must confirm each ballot.
                </Text>
                <TrustBlock />
              </Stack>
            </Collapsible.Content>
          </Collapsible.Root>

          <Stack gap={3}>
            {anchorStatus === 'missing' && (
              <Notice status='warning' title='This site has no list of trusted wardens'>
                Creating a vote checks the wardens against that <Plain id='trusted-list'>list</Plain>. Set one under Advanced or
                in the menu at the top right.
              </Notice>
            )}
            {tried && problem && !busy && (
              <Notice status='warning'>
                <span data-testid='draft-problem'>{problem}</span>
              </Notice>
            )}
            {error && (
              <Notice status='error' title='The vote was not created'>
                {error}
              </Notice>
            )}
            <Button size='lg' onClick={() => void create()} disabled={!anchor || verifiedHub || busy} loading={busy} loadingText={stage} data-testid='create'>
              Create the vote
            </Button>
            <Text fontSize='xs' color='fg.muted'>
              A vote cannot be edited after it is created. This is a demo on a <Plain id='test-network'>test network</Plain>:
              fine for informal choices like a rehearsal day. Votes made here are <Plain id='basic'>basic votes</Plain> and
              their keys stay unencrypted in this browser: do not use this app for a real election, one that is binding or
              could be disputed.
            </Text>
          </Stack>
        </Stack>
      </Grid>
    </Box>
  )
}

export default NewElectionPage
