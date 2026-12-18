import { Box, Stack, Text } from '@chakra-ui/react'
import type { CommitteeMember as ApiCommitteeMember } from '@vocdoni/wardens-sdk'
import { CommitteeGrid, HubReported, PageSection, plural, Term, type CommitteeMember, type MemberStatus } from '@vocdoni/wardens-ui'
import { useComplaints, useLatestSigners } from '~api/hooks'
import type { ElectionDetail, ResultDetail } from '~types/api'

export interface WardenFacts {
  /** Batches this warden signed, of the `sampled` latest ones; `undefined` while they load. */
  signed?: number
  sampled: number
  published: boolean
  abstained: boolean
  /** Verified elections: its part in freezing the counted set. `undefined` when there is no freeze. */
  freeze?: { ready: boolean; ack: boolean }
  complaints: number
}

/** A warden's state in this election in a few words, from what the hub reports of it. */
export const memberStatus = (state: ElectionDetail['state'], facts: WardenFacts): { status: MemberStatus; label: string } => {
  if (facts.abstained) return { status: 'problem', label: 'Abstained from the count' }
  if (facts.published) return { status: 'good', label: 'Sum published' }
  if (state === 'key_ceremony') return { status: 'waiting', label: 'Preparing its key' }
  if (state === 'tallying') return { status: 'waiting', label: 'Sum not published yet' }
  if (state === 'finished' || state === 'failed') return { status: 'unknown', label: 'Published no sum' }
  if (facts.signed === undefined) return { status: 'unknown', label: 'Loading' }
  if (facts.sampled === 0) return { status: 'waiting', label: 'Waiting for ballots' }
  return facts.signed > 0 ? { status: 'good', label: 'Storing ballots' } : { status: 'offline', label: 'No recent signature' }
}

const Facts = ({ facts }: { facts: WardenFacts }) => (
  <Stack gap={0.5} data-testid='warden-facts'>
    {facts.sampled > 0 && (
      <span data-testid='fact-acks'>
        {facts.signed === undefined ? 'Signed …' : `Signed ${facts.signed} of the last ${plural(facts.sampled, 'batch', 'batches')}`}
      </span>
    )}
    {facts.freeze && (
      <span data-testid='fact-freeze'>
        Freeze: {facts.freeze.ready ? 'ready' : 'not ready'}, {facts.freeze.ack ? 'acknowledged' : 'not acknowledged'}
      </span>
    )}
    <span data-testid='fact-complaints'>{facts.complaints === 0 ? 'No complaints' : plural(facts.complaints, 'complaint')}</span>
  </Stack>
)

const name = (m: ApiCommitteeMember) => m.displayName || `Warden ${m.index}`

interface Props {
  election: ElectionDetail
  result?: ResultDetail
}

/** The wardens of this election and what each one did in it, each linking to its own page. */
export const CommitteeTab = ({ election, result }: Props) => {
  const signers = useLatestSigners(election.electionId, election.batchCount, true)
  const complaints = useComplaints(election.electionId, 0, election.complaintCount > 0)
  const members: CommitteeMember[] = election.committee.map((m) => {
    const facts: WardenFacts = {
      signed: signers.ready ? signers.signers.filter((s) => s.includes(m.index)).length : undefined,
      sampled: signers.sampled,
      published: result?.partials.some((p) => p.index === m.index) ?? false,
      abstained: result?.abstains.some((a) => a.index === m.index) ?? false,
      freeze: result?.freeze
        ? { ready: result.freeze.readyIndices.includes(m.index), ack: result.freeze.ackIndices.includes(m.index) }
        : undefined,
      complaints: complaints.data?.complaints.filter((c) => c.index === m.index).length ?? 0,
    }
    const { status, label } = memberStatus(election.state, facts)
    return { id: m.wardenId, label: name(m), status, statusLabel: label, detail: <Facts facts={facts} />, to: `/wardens/${m.wardenId}` }
  })
  return (
    <PageSection
      title='Committee'
      subtitle='The wardens the organizer named to guard this election. Select one to see its page.'
      right={<HubReported />}
    >
      <CommitteeGrid members={members} threshold={election.theta} />
      <Box mt={6} pt={4} borderTop='1px solid' borderColor='border.muted'>
        <Text fontSize='sm' fontWeight='bold' mb={2}>
          How to read this
        </Text>
        <Stack as='ul' gap={2} pl={5} m={0} listStyleType='disc' fontSize='sm' color='fg.muted'>
          <li>
            <strong>
              {election.theta} of {election.nu} wardens needed to open the totals
            </strong>
            : the <Term id='committee'>committee</Term> has {election.nu} wardens and the{' '}
            <Term id='threshold'>threshold</Term> is {election.theta}. Fewer than {election.theta} cannot open anything, so
            no single warden can read a ballot.
          </li>
          <li>
            <strong>Signed batches</strong>: a <Term id='batch'>batch</Term> of ballots enters the log once{' '}
            {election.quorumQ} of {election.nu} wardens (the <Term id='quorum'>quorum</Term>) have signed that they stored
            it.
          </li>
          <li>
            <strong>Sum published</strong>: after voting closes, each warden publishes its piece of the result (its{' '}
            <Term id='partial-sum'>partial sum</Term>). Any {election.theta} of the {election.nu} give the totals.
          </li>
          {election.verified && (
            <li>
              <strong>Freeze</strong>: before counting, the wardens sign the <Term id='counted-set'>counted set</Term>, so
              it cannot change afterwards.
            </li>
          )}
          <li>
            <strong>Complaints</strong>: a warden files a <Term id='complaint'>complaint</Term> when it cannot open its
            share of a ballot.
          </li>
        </Stack>
      </Box>
    </PageSection>
  )
}
