import { Box, Flex, Skeleton, Stack, Table, Tag, Text } from '@chakra-ui/react'
import { useFieldTally, useResult } from '~api/hooks'
import { TallyView } from '~components/election/TallyView'
import { memberName } from '~components/election/committee'
import { DetailGrid, DetailRow } from '~components/shared/DetailGrid'
import { EmptyState } from '~components/shared/EmptyState'
import { HashDisplay } from '~components/shared/HashDisplay'
import { HubReported, QueryError } from '~components/shared/Notice'
import { PageSection } from '~components/shared/PageSection'
import { failureLabel } from '~components/shared/Tags'
import type { ElectionDetail } from '~types/api'
import { count, decimal } from '~utils/format'

const CONSISTENCY: Record<string, { label: string; palette: 'green' | 'yellow'; hint: string }> = {
  consistent: {
    label: 'Cross-checked',
    palette: 'green',
    hint: 'More than θ wardens reported, and all their partial sums lie on one polynomial.',
  },
  no_cross_check: {
    label: 'No cross-check',
    palette: 'yellow',
    hint: 'Exactly θ wardens reported, so there was no extra partial sum to check the others against.',
  },
}

const names = (election: ElectionDetail, indexes: number[] | null) =>
  indexes === null
    ? '—'
    : indexes.length === 0
      ? 'none yet'
      : indexes.map((i) => memberName(election.committee, i)).join(', ')

const WAITING: Record<string, string> = {
  key_ceremony: 'The wardens are still publishing their keys. Voting has not opened.',
  ready: 'Voting is open. A tally exists only after the election closes.',
  closing: 'The election is closing: wardens are reporting exclusions and the counted set is being frozen.',
  tallying: 'The wardens are publishing their partial sums. The tally appears once θ of them agree.',
}

/** The result as the hub reports it: tally, partial sums and, for a verified election, the freeze. */
export const ResultPanel = ({ election }: { election: ElectionDetail }) => {
  const q = useResult(election.electionId)
  const result = q.data
  const consistency = result?.consistency ? CONSISTENCY[result.consistency] : undefined
  const fields = useFieldTally(election.electionId, result?.tally, election.verified)

  return (
    <PageSection title='Result' subtitle='What the hub publishes. Use the verifier to check it.' right={<HubReported />}>
      {q.isError ? (
        <QueryError error={q.error} onRetry={() => void q.refetch()} />
      ) : !result ? (
        <Stack gap={3}>
          <Skeleton height='24px' />
          <Skeleton height='24px' />
        </Stack>
      ) : (
        <Stack gap={5}>
          {result.tally ? (
            <Box>
              <Flex align='center' gap={2} mb={2} wrap='wrap'>
                <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide'>
                  Tally
                </Text>
                {consistency && (
                  <Tag.Root colorPalette={consistency.palette} title={consistency.hint}>
                    <Tag.Label>{consistency.label}</Tag.Label>
                  </Tag.Root>
                )}
              </Flex>
              <TallyView
                tally={result.tally}
                fields={fields}
                label='Tally reported by the hub'
                lanesLabel='Packed lanes reported by the hub'
                decodedNote='Decoded from the packed lanes with the policy this hub serves. Reported by the hub: only a check authenticates it.'
              />
              {consistency && (
                <Text fontSize='xs' color='fg.muted' mt={2}>
                  {consistency.hint}
                </Text>
              )}
            </Box>
          ) : election.state === 'failed' ? (
            <EmptyState
              py={6}
              title='No tally: the election failed'
              hint={`Reason: ${failureLabel(election.failure) ?? 'unknown'}. A failed election is never retried or retallied; the organizer has to create a new one.`}
            />
          ) : (
            <EmptyState py={6} title='No tally yet' hint={WAITING[election.state] ?? 'The election has not finished.'} />
          )}

          {result.partials.length > 0 && (
            <Box>
              <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide' mb={2}>
                Partial sums ({result.partials.length} of {election.nu} wardens, θ = {election.theta})
              </Text>
              <Table.ScrollArea>
                <Table.Root size='sm' variant='outline' aria-label='Partial sums per warden'>
                  <Table.Header>
                    <Table.Row>
                      <Table.ColumnHeader>Warden</Table.ColumnHeader>
                      <Table.ColumnHeader>{election.verified ? 'Sums per packed lane' : 'Sums per field'}</Table.ColumnHeader>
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
              <Text fontSize='xs' color='fg.muted' mt={2}>
                A partial sum is one warden’s share of the tally and reveals nothing alone. Any θ of them give the
                tally.
                {election.verified && ' In a verified election they are shares of the packed lanes, not of the ballot fields.'}
              </Text>
            </Box>
          )}

          <DetailGrid columns={{ base: 1, sm: 2 }}>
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
            {election.verified && (
              <>
                <DetailRow label='Freeze: ready'>{names(election, result.freeze?.readyIndices ?? null)}</DetailRow>
                <DetailRow label='Freeze: acknowledged'>{names(election, result.freeze?.ackIndices ?? null)}</DetailRow>
                <DetailRow label='Counted set digest'>
                  <HashDisplay value={result.freeze?.countedSetDigest ?? null} copyLabel='Counted set digest' />
                </DetailRow>
                <DetailRow label='Commitment sums digest'>
                  <HashDisplay value={result.freeze?.sumsDigest ?? null} copyLabel='Commitment sums digest' />
                </DetailRow>
              </>
            )}
          </DetailGrid>
          {election.verified && (
            <Text fontSize='xs' color='fg.muted'>
              In a verified election the wardens freeze the counted set before tallying: each signs the set and its
              commitment sums, and each partial sum must open those sums.
            </Text>
          )}
        </Stack>
      )}
    </PageSection>
  )
}
