import { Box, Button, Flex, Grid, Input, SimpleGrid, Stack, Text, Textarea } from '@chakra-ui/react'
import { ElectionSubmissionError } from '@vocdoni/wardens-sdk'
import { useState } from 'react'
import { LuPlus } from 'react-icons/lu'
import { useNavigate } from 'react-router'
import { actionErrorText } from '~api/actionErrors'
import { useInfo } from '~api/hooks'
import { TrustBlock } from '~components/hub/TrustBlock'
import { Notice } from '~components/shared/Notice'
import { PageHeader } from '~components/shared/PageHeader'
import { PageSection } from '~components/shared/PageSection'
import { useHub } from '~contexts/HubContext'
import { checkDraft, initialDraft, int, lines, MAX_VOTERS, type Draft } from '~pages/draft'
import { newDemoKey, voterIdOf, withSigningSdk } from '~sdk/signers'
import { fieldLabels, type StoredElection, type StoredVoter } from '~store/elections'
import { useStoredElections } from '~store/ElectionsContext'

const Field = ({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) => (
  <Box>
    <Text as='label' fontSize='xs' color='texts.subtle' textTransform='uppercase' letterSpacing='wide' display='block' mb={1}>
      {label}
    </Text>
    {children}
    {hint && (
      <Text fontSize='xs' color='fg.muted' mt={1}>
        {hint}
      </Text>
    )}
  </Box>
)

const NewElectionPage = () => {
  const { hubUrl, trust } = useHub()
  const info = useInfo()
  const { save } = useStoredElections()
  const navigate = useNavigate()
  const [draft, setDraft] = useState(initialDraft)
  const [stage, setStage] = useState<string>()
  const [error, setError] = useState<string>()

  const set = (key: keyof Draft) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) =>
    setDraft((d) => ({ ...d, [key]: e.target.value }))

  const anchor = trust.resolved.status === 'ready' ? trust.resolved : undefined
  const verifiedHub = info.data?.verified === true
  const problem = checkDraft(draft)
  const busy = stage !== undefined
  const connected = info.data?.wardensConnected

  const create = async () => {
    if (problem || !anchor) return
    setError(undefined)
    try {
      const options = lines(draft.options)
      const n = int(draft.voters)
      setStage('Making the organizer and voter keys…')
      const organizer = await newDemoKey()
      const voters: StoredVoter[] = []
      for (let i = 0; i < n; i++) {
        const key = await newDemoKey()
        voters.push({ name: `Voter ${i + 1}`, ...key, voterId: await voterIdOf(key.publicKey), weight: 1 })
      }
      const externalVoterIds = lines(draft.externalIds).map((id) => id.toLowerCase().replace(/^0x/, ''))
      const end = new Date(Date.now() + int(draft.minutes) * 60_000)

      const record = (electionId: string, paramsHex: string): StoredElection => ({
        hubUrl,
        electionId,
        paramsHex,
        title: draft.title.trim(),
        createdAt: new Date().toISOString(),
        end: end.toISOString(),
        numFields: options.length,
        maxValue: BigInt(draft.maxValue).toString(),
        fieldNames: fieldLabels(options.length, options),
        nu: int(draft.nu),
        theta: int(draft.theta),
        quorumQ: int(draft.quorumQ),
        organizer,
        voters,
        externalVoterIds,
      })

      setStage('Asking the hub to create the election…')
      let created
      try {
        created = await withSigningSdk(hubUrl, anchor, organizer.seed, (sdk) =>
          sdk.createElection({
            nu: int(draft.nu),
            theta: int(draft.theta),
            quorumQ: int(draft.quorumQ),
            end,
            eligibility: {
              type: 'census',
              voters: [
                ...voters.map((v) => ({ publicKey: v.publicKey, weight: v.weight })),
                ...externalVoterIds.map((voterId) => ({ voterId, weight: 1 })),
              ],
            },
            ballot: { type: 'stock', numFields: options.length, maxValue: BigInt(draft.maxValue) },
          })
        )
      } catch (err) {
        // The election may exist: keep its keys, so it can still be voted in and closed from here.
        if (err instanceof ElectionSubmissionError && err.outcome === 'unknown') save(record(err.electionId, err.paramsHex))
        throw err
      }
      save(record(created.electionId, created.paramsHex))
      navigate(`/elections/${created.electionId}`)
    } catch (err) {
      setError(actionErrorText(err))
    } finally {
      setStage(undefined)
    }
  }

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      <PageHeader
        title='New election'
        subtitle={<>A stock election on the hub at {hubUrl}, with voters this browser makes up.</>}
      />

      {verifiedHub && (
        <Notice status='warning' title='This hub runs verified elections only'>
          A verified election needs a policy file installed on the hub and its wardens, which a browser cannot do.
          Switch to a stock hub in the hub menu.
        </Notice>
      )}

      <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 3fr) minmax(0, 2fr)' }} alignItems='start'>
        <Stack gap={6}>
          <PageSection title='Ballot' subtitle='Each field takes a whole number from 0 to the maximum; the result is the sum per field.'>
            <Stack gap={4}>
              <Field label='Title' hint='A label for this browser only. The protocol has no election title.'>
                <Input value={draft.title} onChange={set('title')} maxLength={80} aria-label='Title' />
              </Field>
              <Field label='Fields' hint='One per line. For a single choice, keep the maximum at 1 and vote 1 in one field.'>
                <Textarea value={draft.options} onChange={set('options')} rows={4} aria-label='Fields, one per line' />
              </Field>
              <Field label='Maximum value per field'>
                <Input value={draft.maxValue} onChange={set('maxValue')} inputMode='numeric' maxW='200px' aria-label='Maximum value' />
              </Field>
            </Stack>
          </PageSection>

          <PageSection title='Census' subtitle='Who may vote. The app holds a throwaway key for each voter it makes.'>
            <Stack gap={4}>
              <Field label='Voters to make' hint={`Up to ${MAX_VOTERS}. Each gets a key and weight 1.`}>
                <Input value={draft.voters} onChange={set('voters')} inputMode='numeric' maxW='200px' aria-label='Voters to make' />
              </Field>
              <Field label='Extra voter ids (optional)' hint='One per line, 64 hex characters. Their keys are elsewhere: a voter id is H("voter-id", public key).'>
                <Textarea value={draft.externalIds} onChange={set('externalIds')} rows={2} fontFamily='mono' fontSize='xs' aria-label='Extra voter ids' />
              </Field>
            </Stack>
          </PageSection>
        </Stack>

        <Stack gap={6}>
          <PageSection title='Committee and timing'>
            <Stack gap={4}>
              <SimpleGrid columns={3} gap={3}>
                <Field label='Wardens ν'>
                  <Input value={draft.nu} onChange={set('nu')} inputMode='numeric' aria-label='Committee size' />
                </Field>
                <Field label='Threshold θ'>
                  <Input value={draft.theta} onChange={set('theta')} inputMode='numeric' aria-label='Threshold' />
                </Field>
                <Field label='Quorum q'>
                  <Input value={draft.quorumQ} onChange={set('quorumQ')} inputMode='numeric' aria-label='Custody quorum' />
                </Field>
              </SimpleGrid>
              <Text fontSize='xs' color='fg.muted'>
                {connected !== undefined
                  ? `${connected} of the hub’s wardens are connected; the committee takes the first ν of them that are in your trusted list.`
                  : 'The committee takes the first ν connected wardens that are in your trusted list.'}
              </Text>
              <Field label='Voting lasts (minutes)' hint='The organizer can close earlier from the election page.'>
                <Input value={draft.minutes} onChange={set('minutes')} inputMode='numeric' maxW='200px' aria-label='Duration in minutes' />
              </Field>
            </Stack>
          </PageSection>

          <TrustBlock />

          {!anchor && trust.resolved.status !== 'loading' && (
            <Notice status='warning' title='A trusted-wardens list is needed'>
              Creating an election checks the hub’s wardens against the list. Paste or upload one in the hub menu.
            </Notice>
          )}
          {problem && !busy && <Notice status='neutral'>{problem}</Notice>}
          {error && (
            <Notice status='error' title='The election was not created'>
              {error}
            </Notice>
          )}

          <Notice status='warning' title='Demo keys'>
            The organizer and voter keys this makes are kept unencrypted in this browser’s storage. Use them on a test
            network only.
          </Notice>

          <Flex gap={3} align='center' wrap='wrap'>
            <Button onClick={() => void create()} disabled={Boolean(problem) || !anchor || verifiedHub || busy} loading={busy}>
              <LuPlus /> Create the election
            </Button>
            {stage && (
              <Text fontSize='sm' color='fg.muted' role='status'>
                {stage}
              </Text>
            )}
          </Flex>
        </Stack>
      </Grid>
    </Grid>
  )
}

export default NewElectionPage
