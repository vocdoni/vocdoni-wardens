import { Box, Heading, Skeleton, Stack, Table, Text } from '@chakra-ui/react'
import type { ElectionDetail } from '@vocdoni/wardens-sdk'
import { count, Gauge, Notice, QueryError, ResultBars, useHub } from '@vocdoni/wardens-ui'
import type { Description } from '~api/description'
import { useDecodedTally, useResult } from '~api/hooks'
import { useResultCheck } from '~api/useResultCheck'
import { Detail, Plain } from '~components/help/Plain'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { hubQuery } from '~config/hubParam'
import { defaultHub } from '~sdk/defaultHub'
import { ResultCheck } from './ResultCheck'
import {
  BASIC_VOTE,
  DESCRIPTION_MISMATCH,
  fieldRows,
  NOT_PROVEN,
  OPEN_MODE_NOTE,
  questionViews,
  TOTALS_DO_NOT_ADD_UP,
  type QuestionView,
} from '~lib/results'

/** Exact values, never bars or shares: for totals that do not add up and for unnamed fields. */
const RawTable = ({ title, rows }: { title: string; rows: { label: string; value: string }[] }) => (
  <Table.ScrollArea>
    <Table.Root size='sm' variant='outline' aria-label={title} data-testid='raw-results'>
      <Table.Header>
        <Table.Row>
          <Table.ColumnHeader>Option</Table.ColumnHeader>
          <Table.ColumnHeader textAlign='end'>Published total</Table.ColumnHeader>
        </Table.Row>
      </Table.Header>
      <Table.Body>
        {rows.map((row, i) => (
          <Table.Row key={i}>
            <Table.Cell overflowWrap='anywhere'>{row.label}</Table.Cell>
            <Table.Cell textAlign='end' fontFamily='mono' data-testid='raw-value'>
              {row.value}
            </Table.Cell>
          </Table.Row>
        ))}
      </Table.Body>
    </Table.Root>
  </Table.ScrollArea>
)

export const QuestionResult = ({ view, index, total }: { view: QuestionView; index: number; total: number }) => (
  <Box as='section' data-testid='question-result' data-consistent={view.consistent || undefined}>
    {total > 1 && (
      <Text fontSize='xs' color='fg.subtle' textTransform='uppercase' letterSpacing='wide' mb={1}>
        Question <Text as='span' fontFamily='mono'>{index + 1}</Text>
      </Text>
    )}
    <Heading as='h3' size='lg' overflowWrap='anywhere'>
      {view.title}
    </Heading>
    {view.type === 'ranked' && view.consistent && (
      <Text fontSize='sm' color='fg.muted' mt={1}>
        Ranked question: each ballot gives its first choice the most points and its last choice none. Points are not votes.
      </Text>
    )}
    {view.type === 'multiple' && view.consistent && (
      <Text fontSize='sm' color='fg.muted' mt={1}>
        Voters could choose several options, so the percentages are of the ballots and may add up to more than 100%.
      </Text>
    )}
    <Box mt={3}>
      {view.consistent ? (
        <ResultBars
          rows={view.rows}
          title={view.title}
          unit={view.unit}
          total={view.total}
          showShares={view.showShares}
          leaderLabel={view.leaderLabel}
        />
      ) : (
        <Stack gap={3}>
          <Notice status='warning'>{TOTALS_DO_NOT_ADD_UP}</Notice>
          <RawTable title={view.title} rows={view.raw} />
        </Stack>
      )}
    </Box>
  </Box>
)

interface Props {
  election: ElectionDetail
  description: Description | undefined
}

/** The published result by question, with turnout and what the numbers do and do not prove. */
export const ResultsBlock = ({ election, description }: Props) => {
  const { hubUrl } = useHub()
  const q = useResult(election.electionId)
  const doc = description?.status === 'ok' ? description.doc : undefined
  const published = q.data?.tally ?? undefined
  const final = election.state === 'finished'
  const check = useResultCheck(election.electionId, final ? published : undefined)
  // A check that computed other totals shows its own: the page says the service published others.
  const tally = check?.status === 'done' && check.outcome.kind === 'differs' ? check.outcome.tally : published
  // A hub before schema 17 has no counted number; it has no descriptions either.
  const counted = q.data?.countedCount ?? election.voterCount
  const decoded = useDecodedTally(doc, election.paramsHex, tally, counted)
  const eligibility = election.params.eligibility

  if (q.isError) return <QueryError error={q.error} onRetry={() => void q.refetch()} />
  if (election.state === 'failed') {
    return (
      <Notice status='error' title='This vote failed'>
        The <Plain id='guardians'>independent guardians</Plain> could not finish it, so there is no result.
      </Notice>
    )
  }
  if (!tally) {
    return (
      <Notice status='info' title='Counting'>
        Voting has closed. The <Plain id='guardians'>independent guardians</Plain> are adding up the sealed ballots; the result
        appears here in a moment.
      </Notice>
    )
  }

  return (
    <Stack gap={6} data-testid='result-block'>
      {check && <ResultCheck check={check} explorerHref={explorerLinks(readExplorerUrl(), hubQuery(hubUrl, defaultHub())).election(election.electionId)} />}
      {eligibility.type === 'census' ? (
        <Box alignSelf='center'>
          <Gauge value={election.voterCount} total={eligibility.size} label='Turnout' unit='voters' data-testid='turnout' />
        </Box>
      ) : (
        <Text data-testid='turnout-open'>
          <Text as='span' fontFamily='mono' fontWeight='bold'>
            {count(election.voterCount)}
          </Text>{' '}
          {election.voterCount === 1 ? 'person' : 'people'} voted. Up to{' '}
          <Text as='span' fontFamily='mono'>
            {count(eligibility.maxVoters)}
          </Text>{' '}
          {final ? 'could' : 'may'} take part.
        </Text>
      )}

      {doc ? (
        decoded.data ? (
          questionViews(doc.metadata, decoded.data, { final, counted }).map((view, i, all) => (
            <QuestionResult key={i} view={view} index={i} total={all.length} />
          ))
        ) : decoded.isError ? (
          <Notice status='error' title='The result could not be read'>
            The published totals do not fit this vote’s questions.
          </Notice>
        ) : (
          <Skeleton height='160px' />
        )
      ) : (
        <Stack gap={3}>
          {description?.status === 'mismatch' && <Notice status='warning'>{DESCRIPTION_MISMATCH}</Notice>}
          <RawTable title='Published totals' rows={fieldRows(tally)} />
        </Stack>
      )}

      <Stack gap={2}>
        {!election.verified && (
          <Notice status='warning' title={BASIC_VOTE}>
            <span data-testid='stock-notice'>{NOT_PROVEN}</span>
            <Detail summary='What this means'>
              This is a <Plain id='basic'>basic vote</Plain>. Ballots are sealed, so nobody can look inside one, and in a basic vote
              nothing proves that each ballot was filled in by the rules. This app always fills them in correctly, but a person who
              is allowed to vote and uses a modified app could send a ballot worth more than one vote. Outsiders cannot. For a
              decision that someone might dispute, do not rely on a basic vote.
            </Detail>
          </Notice>
        )}
        {doc?.metadata.access === 'open' && <Notice status='neutral'>{OPEN_MODE_NOTE}</Notice>}
      </Stack>
    </Stack>
  )
}
