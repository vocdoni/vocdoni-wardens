import { Box, Grid, SimpleGrid, Skeleton, Stack, Tabs, Text } from '@chakra-ui/react'
import { isId } from '@vocdoni/wardens-sdk'
import { count, describeError, Notice, PageSection, percent, plural, QueryError, Term, useHub } from '@vocdoni/wardens-ui'
import { LuInbox, LuPercent, LuShield, LuUsers } from 'react-icons/lu'
import { Link as RouterLink, useParams, useSearchParams } from 'react-router'
import { useElection, useFieldTally, useLayoutResult, useMetadata, useResult } from '~api/hooks'
import { CommitteeTab } from '~components/election/CommitteeTab'
import { ElectionMissing } from '~components/election/ElectionChrome'
import { ElectionHeader } from '~components/election/ElectionHeader'
import { ElectionTimeline } from '~components/election/ElectionTimeline'
import { BatchesTable, ComplaintsTable, ExclusionsTable } from '~components/election/LogTables'
import { ParamsPanel } from '~components/election/ParamsPanel'
import { ParticipationTab } from '~components/election/ParticipationTab'
import { PartialsPanel } from '~components/election/PartialsPanel'
import { ResultBlock } from '~components/election/ResultBlock'
import { Figure } from '~components/shared/Figure'
import { HubParamNotice } from '~components/shared/HubParamNotice'
import { HubSays } from '~components/shared/HubSays'
import { VerifyPanel } from '~components/verify/VerifyPanel'
import { ballotsHelp, resultMark, sameTally } from '~election/present'
import { useHubParam } from '~hooks/useHubParam'
import { useElectionCheck } from '~verify/useElectionCheck'

const TABS = ['results', 'participation', 'committee', 'log', 'technical'] as const
type Tab = (typeof TABS)[number]
const LABELS: Record<Tab, string> = {
  results: 'Results',
  participation: 'Participation',
  committee: 'Committee',
  log: 'Log',
  technical: 'Technical',
}

const Loading = () => (
  <Stack gap={4} aria-busy='true' aria-label='Loading election'>
    <Skeleton height='40px' width='50%' />
    <Skeleton height='120px' />
    <Skeleton height='260px' />
  </Stack>
)

const ElectionDetailPage = () => {
  const { electionId = '' } = useParams()
  const { app, hubUrl } = useHub()
  const hubParam = useHubParam()
  const [search, setSearch] = useSearchParams()
  const valid = isId(electionId) && !hubParam.switching
  const q = useElection(valid ? electionId : undefined)
  const election = q.data
  const metadata = useMetadata(election?.electionId)
  const result = useResult(election?.electionId)
  // `?check=manual` opens the page as the hub reports it, for whoever wants to start the check by hand.
  const check = useElectionCheck(election, search.get('check') !== 'manual')

  // After a passed check the block shows the check's totals: they are the ones the browser computed.
  const mark = resultMark(check.report)
  const hubTally = result.data?.tally ?? null
  const tally = mark && check.report ? check.report.tally : hubTally
  const matches = mark && result.data ? sameTally(tally, hubTally) : undefined
  const fields = useFieldTally(electionId, tally, mark ? check.report?.paramsDigest : undefined)
  // After a passed check the count is the check's own; the hub's goes only with the hub's totals.
  const checkedCount = mark ? (check.report?.countedCount ?? check.report?.receipt?.countedTotal) : undefined
  const counted = checkedCount ?? result.data?.countedCount
  const doc = metadata.status === 'ok' ? metadata.doc : undefined
  // A checked tally is read only with a description of the params the check authenticated.
  const read = useLayoutResult(electionId, doc, tally, counted, mark ? check.report?.paramsDigest : undefined)

  if (hubParam.switching) return <Loading />
  if (!isId(electionId)) return <ElectionMissing reason='An election id is 64 hexadecimal characters.' />
  if (q.isError) {
    return describeError(q.error, hubUrl, app.noun).notFound ? (
      <ElectionMissing reason='The hub does not know this id. It may belong to another hub: check the hub menu in the header.' />
    ) : (
      <QueryError error={q.error} onRetry={() => void q.refetch()} />
    )
  }
  if (!election) return <Loading />

  const raw = search.get('tab')
  const tab: Tab = TABS.includes(raw as Tab) ? (raw as Tab) : 'results'
  const setTab = (next: string) => {
    const params = new URLSearchParams(search)
    if (next === 'results') params.delete('tab')
    else params.set('tab', next)
    setSearch(params, { replace: true })
  }
  const eligibility = election.params.eligibility

  return (
    <Grid gap={6} templateColumns='minmax(0, 1fr)'>
      {hubParam.refused && <HubParamNotice />}
      <ElectionHeader election={election} metadata={metadata} />
      {election.group && (
        <Notice status='info' title='Claims to belong to a group (unverified)'>
          Shard {election.group.shard + 1} of {election.group.shards}
          {election.group.attempt > 0 ? `, rerun ${election.group.attempt}` : ''}.{' '}
          {election.group.manifestDigest ? (
            <RouterLink to={`/groups/${election.group.groupId}?digest=${election.group.manifestDigest}&from=hub`}>
              Open the group with the manifest this hub holds
            </RouterLink>
          ) : (
            'This hub holds no manifest for it yet.'
          )}{' '}
          Compare its digest with the one the organizer published.
        </Notice>
      )}

      <SimpleGrid columns={{ base: 2, lg: 4 }} gap={3} aria-label='Election figures'>
        <Figure
          icon={<LuUsers />}
          label='People who voted'
          value={count(election.voterCount)}
          help='Each person counts once, however many times they voted'
          data-testid='head-voters'
        />
        {eligibility.type === 'census' ? (
          <Figure
            icon={<LuPercent />}
            label='Turnout'
            value={percent(election.voterCount, eligibility.size)}
            help={`${count(election.voterCount)} of the ${plural(eligibility.size, 'person', 'people')} on the voter list voted`}
            data-testid='head-turnout'
          />
        ) : (
          <Figure
            icon={<LuPercent />}
            label='Turnout'
            value='—'
            help={`No voter list: up to ${count(eligibility.maxVoters)} may take part`}
            data-testid='head-turnout'
          />
        )}
        <Figure
          icon={<LuInbox />}
          label='Ballots received'
          value={count(election.ballotCount)}
          help={
            election.queuedCount > 0
              ? `${ballotsHelp(election.ballotCount, election.voterCount)}. ${count(election.queuedCount)} more waiting for the wardens`
              : ballotsHelp(election.ballotCount, election.voterCount)
          }
          data-testid='head-ballots'
        />
        <Figure
          icon={<LuShield />}
          label={
            <>
              <Term id='warden'>Wardens</Term> needed to open the totals
            </>
          }
          value={`${election.theta} of ${election.nu}`}
          help={`${election.nu} wardens guard this election. Fewer than ${election.theta} together cannot open anything`}
          data-testid='head-wardens'
        />
      </SimpleGrid>

      <Tabs.Root value={tab} onValueChange={(e) => setTab(e.value)} lazyMount>
        <Tabs.List mb={6} maxW='full' overflowX='auto' flexWrap='nowrap' data-testid='election-tabs'>
          {TABS.map((t) => (
            <Tabs.Trigger key={t} value={t} flexShrink={0}>
              {LABELS[t]}
            </Tabs.Trigger>
          ))}
        </Tabs.List>

        <Tabs.Content value='results' p={0}>
          <Grid gap={6} templateColumns={{ base: 'minmax(0, 1fr)', xl: 'minmax(0, 3fr) minmax(0, 2fr)' }} alignItems='start'>
            {result.isError ? (
              <QueryError error={result.error} onRetry={() => void result.refetch()} />
            ) : !result.data ? (
              <Skeleton height='260px' borderRadius='lg' />
            ) : (
              <ResultBlock
                election={election}
                doc={doc}
                tally={tally}
                result={read.result}
                decoding={metadata.status === 'loading' || read.pending}
                fields={fields}
                counted={counted}
                mark={mark}
                proofsChecked={mark !== null && check.report?.ballotProofsChecked === true}
                paramsMismatch={read.mismatch}
                checking={check.state.status === 'running'}
                waitsForReader={check.tooLargeForAuto}
                differs={matches === false}
              />
            )}
            <Stack gap={6} minW={0}>
              <VerifyPanel election={election} check={check} matchesPublished={matches} />
              <ElectionTimeline election={election} />
            </Stack>
          </Grid>
        </Tabs.Content>

        <Tabs.Content value='participation' p={0}>
          <ParticipationTab election={election} result={result.data} />
        </Tabs.Content>

        <Tabs.Content value='committee' p={0}>
          <CommitteeTab election={election} result={result.data} />
        </Tabs.Content>

        <Tabs.Content value='log' p={0}>
          <PageSection
            title='Public log'
            subtitle='Every sealed ballot the hub accepted, in the order it was logged. Anyone can read it, and nobody can read a ballot.'
            right={<HubSays />}
          >
            <Text fontSize='sm' color='fg.muted' mb={4} maxW='3xl'>
              Ballots enter the log in groups called <Term id='batch'>batches</Term>, each signed by a <Term id='quorum'>quorum</Term> of
              wardens. Each batch is chained to the one before it by the <Term id='log-head'>log head</Term>, so an old
              batch cannot be changed or removed unnoticed. <Term id='excluded'>Excluded</Term> ballots and{' '}
              <Term id='complaint'>complaints</Term> are listed too.
            </Text>
            <Tabs.Root defaultValue='batches' lazyMount variant='subtle' size='sm'>
              <Tabs.List mb={4}>
                <Tabs.Trigger value='batches'>Batches · {count(election.batchCount)}</Tabs.Trigger>
                <Tabs.Trigger value='exclusions'>Exclusions · {count(election.excludedCount)}</Tabs.Trigger>
                <Tabs.Trigger value='complaints'>Complaints · {count(election.complaintCount)}</Tabs.Trigger>
              </Tabs.List>
              <Box>
                <Tabs.Content value='batches' p={0}>
                  <BatchesTable election={election} />
                </Tabs.Content>
                <Tabs.Content value='exclusions' p={0}>
                  <ExclusionsTable election={election} />
                </Tabs.Content>
                <Tabs.Content value='complaints' p={0}>
                  <ComplaintsTable election={election} />
                </Tabs.Content>
              </Box>
            </Tabs.Root>
          </PageSection>
        </Tabs.Content>

        <Tabs.Content value='technical' p={0}>
          <Grid gap={6} templateColumns='minmax(0, 1fr)'>
            <Text fontSize='sm' color='fg.muted' maxW='3xl'>
              For auditors: the settings the organizer signed, the keys and fingerprints, and the pieces the totals were
              opened from. The <Term id='params-digest'>params digest</Term> of a check fixes all of these settings at once.
            </Text>
            <ParamsPanel election={election} metadata={metadata} />
            {result.data && <PartialsPanel election={election} result={result.data} bodiesBound={check.report?.bodiesBoundByFreeze} />}
          </Grid>
        </Tabs.Content>
      </Tabs.Root>
    </Grid>
  )
}

export default ElectionDetailPage
