import { Table, Text } from '@chakra-ui/react'
import { count, decimal, HashDisplay, HubReported, PageSection, Term } from '@vocdoni/wardens-ui'
import { memberName } from '~components/election/committee'
import { ProtocolRows } from '~components/election/ParamsPanel'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { proofsRootRow } from '~election/protocol'
import type { ElectionDetail, ResultDetail } from '~types/api'

const CONSISTENCY: Record<string, string> = {
  consistent: 'Cross-checked: more than θ wardens reported, and all their partial sums agree.',
  no_cross_check: 'No cross-check: exactly θ wardens reported, so there was no extra partial sum to check the others against.',
}

const names = (election: ElectionDetail, indexes: number[] | null) =>
  indexes === null ? '—' : indexes.length === 0 ? 'none yet' : indexes.map((i) => memberName(election.committee, i)).join(', ')

/** The pieces the totals were opened from: the freeze and each warden's partial sum. */
interface Props {
  election: ElectionDetail
  result: ResultDetail
  /** `bodiesBoundByFreeze` of the check this page ran, when one passed. */
  bodiesBound?: boolean | null
}

export const PartialsPanel = ({ election, result, bodiesBound }: Props) => (
  <PageSection
    title='How the totals were opened'
    subtitle='Each warden adds up its shares of the counted ballots. One sum alone shows nothing.'
    right={<HubReported />}
  >
    {result.partials.length > 0 ? (
      <>
        <Text fontSize='sm' color='fg.muted' mb={2}>
          <Term id='partial-sum'>Partial sums</Term> published by {result.partials.length} of {election.nu} wardens; {election.theta} of {election.nu} wardens are needed
          to open the totals.
          {result.consistency && ` ${CONSISTENCY[result.consistency]}`}
        </Text>
        <Table.ScrollArea>
          <Table.Root size='sm' variant='outline' aria-label='Partial sums per warden'>
            <Table.Header>
              <Table.Row>
                <Table.ColumnHeader>Warden</Table.ColumnHeader>
                <Table.ColumnHeader>Sums per packed lane</Table.ColumnHeader>
                <Table.ColumnHeader>Counted set</Table.ColumnHeader>
              </Table.Row>
            </Table.Header>
            <Table.Body>
              {result.partials.map((p) => (
                <Table.Row key={p.index}>
                  <Table.Cell whiteSpace='nowrap'>
                    {memberName(election.committee, p.index)}
                    <Text as='span' color='fg.muted'>
                      {' '}
                      #{p.index}
                    </Text>
                  </Table.Cell>
                  <Table.Cell fontFamily='mono' fontSize='xs' overflowWrap='anywhere'>
                    {p.sums.map(decimal).join(' · ')}
                  </Table.Cell>
                  <Table.Cell>
                    <HashDisplay value={p.countedSetDigest} copyLabel='Counted set digest' />
                  </Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table.Root>
        </Table.ScrollArea>
      </>
    ) : (
      <Text fontSize='sm' color='fg.muted'>
        No warden has published a partial sum yet.
      </Text>
    )}
    <DetailGrid columns={{ base: 1, sm: 2 }} mt={6}>
      <DetailRow label='Excluded ballots'>{count(result.excludedCount)}</DetailRow>
      <DetailRow label='Exclusion set digest'>
        <HashDisplay value={result.exclusionDigest} copyLabel='Exclusion set digest' />
      </DetailRow>
      {result.abstains.length > 0 && (
        <DetailRow label='Abstained'>
          {names(
            election,
            result.abstains.map((a) => a.index)
          )}
        </DetailRow>
      )}
      <DetailRow label='Freeze: ready'>{names(election, result.freeze?.readyIndices ?? null)}</DetailRow>
      <DetailRow label='Freeze: acknowledged'>{names(election, result.freeze?.ackIndices ?? null)}</DetailRow>
      <DetailRow label='Counted set digest'>
        <HashDisplay value={result.freeze?.countedSetDigest ?? null} copyLabel='Counted set digest' />
      </DetailRow>
      <DetailRow label='Commitment sums digest'>
        <HashDisplay value={result.freeze?.sumsDigest ?? null} copyLabel='Commitment sums digest' />
      </DetailRow>
      {result.freeze && <ProtocolRows rows={[proofsRootRow(result.freeze.proofsRoot, bodiesBound)]} />}
    </DetailGrid>
    <Text fontSize='xs' color='fg.muted' mt={3}>
      The wardens freeze the counted set before tallying: each signs the set and its commitment sums, and each partial
      sum must open those sums.
    </Text>
  </PageSection>
)
