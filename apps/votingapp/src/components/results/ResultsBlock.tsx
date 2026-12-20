import { Box, Skeleton, Stack, Table, Text } from '@chakra-ui/react'
import { VerificationError, type ElectionDetail } from '@vocdoni/wardens-sdk'
import { count, Gauge, Notice, QueryError, ResultBars, useHub } from '@vocdoni/wardens-ui'
import type { Description } from '~api/description'
import { useDecodedTally, useFieldTally, useResult } from '~api/hooks'
import { useResultCheck } from '~api/useResultCheck'
import { Plain } from '~components/help/Plain'
import { explorerLinks, readExplorerUrl } from '~config/explorer'
import { hubQuery } from '~config/hubParam'
import { defaultHub } from '~sdk/defaultHub'
import { ResultCheck } from './ResultCheck'
import { ballotView } from '~lib/answers'
import { DESCRIPTION_MISMATCH, fieldRows, OPEN_MODE_NOTE, resultView, TOTALS_DO_NOT_ADD_UP, type ResultView } from '~lib/results'

/** Exact values, never bars or shares: for totals that do not add up and for unnamed fields. */
const RawTable = ({ title, rows }: { title: string; rows: { label: string; value: string }[] }) => (
  <Table.ScrollArea>
    <Table.Root size='sm' variant='outline' aria-label={title} data-testid='raw-results'>
      <Table.Header>
        <Table.Row>
          <Table.ColumnHeader>Line</Table.ColumnHeader>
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

/** One layout's result: how to read it in a sentence, then bars, or exact numbers when it does not add up. */
export const LayoutResultView = ({ title, view }: { title: string; view: ResultView }) => (
  <Box as='section' aria-label={title} data-testid='question-result' data-layout={view.kind} data-consistent={view.consistent || undefined}>
    {view.note && (
      <Text fontSize='sm' color='fg.muted' data-testid='result-note'>
        {view.note}
      </Text>
    )}
    <Box mt={view.note ? 3 : 0}>
      {view.consistent ? (
        <ResultBars
          rows={view.rows}
          title={title}
          unit={view.unit}
          total={view.total}
          showShares={view.showShares}
          leaderLabel={view.leaderLabel}
          rowLabel={view.rowLabel}
        />
      ) : (
        <Stack gap={3}>
          <Notice status='warning'>{TOTALS_DO_NOT_ADD_UP}</Notice>
          <RawTable title={title} rows={view.raw} />
        </Stack>
      )}
    </Box>
  </Box>
)

interface Props {
  election: ElectionDetail
  description: Description | undefined
}

/** The published result read by the vote's layout, with turnout and what the page checked. */
export const ResultsBlock = ({ election, description }: Props) => {
  const { hubUrl } = useHub()
  const q = useResult(election.electionId)
  const doc = description?.status === 'ok' ? description.doc : undefined
  const published = q.data?.tally ?? undefined
  const final = election.state === 'finished'
  const check = useResultCheck(election.electionId, final ? published : undefined)
  // A check that computed other totals shows its own: the page says the service published others.
  const tally = check?.status === 'done' && check.outcome.kind === 'differs' ? check.outcome.tally : published
  // After a check the count is the one it rebuilt. A hub before schema 17 has no counted number; it has no descriptions either.
  const outcome = check?.status === 'done' ? check.outcome : undefined
  const passed = outcome && (outcome.kind === 'checked' || outcome.kind === 'self' || outcome.kind === 'differs') ? outcome : undefined
  const counted = passed?.counted ?? q.data?.countedCount ?? election.voterCount
  // Checked totals are read only with a description of the params the check authenticated.
  const decoded = useDecodedTally(doc, tally, counted, passed?.paramsDigest ?? undefined)
  const mismatch = decoded.error instanceof VerificationError && decoded.error.reason === 'params_mismatch'
  const fields = useFieldTally(election.electionId, tally, !doc)
  const eligibility = election.params.eligibility

  if (q.isError) return <QueryError error={q.error} onRetry={() => void q.refetch()} />
  if (election.state === 'failed') {
    return (
      <Notice status='error' title='This vote failed'>
        The <Plain id='wardens'>wardens</Plain> could not finish it, so there is no result.
      </Notice>
    )
  }
  if (!tally) {
    return (
      <Notice status='info' title='Counting'>
        Voting has closed. The <Plain id='wardens'>wardens</Plain> are adding up the sealed ballots; the result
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

      {doc && mismatch ? (
        <Stack gap={3}>
          <Box data-testid='params-mismatch'>
            <Notice status='error' title='The description does not match the checked vote'>
              The voting service sent this vote’s description with other settings than the ones this page checked, so the
              checked totals are not read per option here.
            </Notice>
          </Box>
          <RawTable title='Checked totals' rows={fieldRows(tally, 'Checked number')} />
        </Stack>
      ) : doc ? (
        decoded.data ? (
          <LayoutResultView title={doc.metadata.title} view={resultView(ballotView(doc), decoded.data, { final, counted })} />
        ) : decoded.isError ? (
          <Notice status='error' title='The result could not be read'>
            The published totals do not fit this vote’s ballot.
          </Notice>
        ) : (
          <Skeleton height='160px' />
        )
      ) : (
        <Stack gap={3}>
          {description?.status === 'mismatch' && <Notice status='warning'>{DESCRIPTION_MISMATCH}</Notice>}
          {fields.isLoading ? (
            <Skeleton height='120px' />
          ) : (
            <RawTable title='Published totals' rows={fields.data ? fieldRows(fields.data) : fieldRows(tally, 'Published number')} />
          )}
        </Stack>
      )}

      {doc?.metadata.access === 'open' && <Notice status='neutral'>{OPEN_MODE_NOTE}</Notice>}
    </Stack>
  )
}
