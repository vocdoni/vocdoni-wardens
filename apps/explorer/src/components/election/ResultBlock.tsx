import { Box, Flex, Heading, Skeleton, Stack, Table, Text } from '@chakra-ui/react'
import type { LayoutResult, MetadataDocument } from '@vocdoni/wardens-sdk'
import { decimal, EmptyState, failureLabel, Notice, percent, plural, ResultBars, Term, vizVar, type VizColor } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import type { IconType } from 'react-icons'
import { LuBadgeCheck, LuCircleDashed, LuScale, LuTriangleAlert } from 'react-icons/lu'
import type { FieldTally } from '~api/hooks'
import { TallyView } from '~components/election/TallyView'
import { HubSays } from '~components/shared/HubSays'
import { layoutView, NOT_APPROVED_LABEL, TEXT, type LayoutView, type ResultMark, type StatementView } from '~election/present'
import type { ElectionDetail } from '~types/api'

const WAITING: Record<string, string> = {
  key_ceremony: 'The wardens are still preparing their keys. Voting has not opened.',
  ready: 'Voting is open. Nobody can see any totals until it closes, not even the wardens.',
  closing: 'Voting has closed. The wardens are agreeing on which ballots count.',
  tallying: 'The wardens are adding up their shares. The totals appear once enough of them have published theirs.',
}

const POINTS = { one: 'point', many: 'points' }

/** Totals that fail the sum checks: the exact numbers, no bars, no shares, no leader. */
const BrokenTotals = ({ view, title }: { view: LayoutView; title: string }) => (
  <Stack gap={3} data-testid='broken-totals'>
    <Notice status='warning' title={TEXT.inconsistent}>
      The numbers below are what the wardens opened, shown exactly. They cannot be read as votes.
    </Notice>
    <Table.ScrollArea>
      <Table.Root size='sm' variant='outline' aria-label={`${title}: reported totals`}>
        <Table.Header>
          <Table.Row>
            <Table.ColumnHeader>Option</Table.ColumnHeader>
            <Table.ColumnHeader textAlign='end'>Reported total</Table.ColumnHeader>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {view.raw.map((o, i) => (
            <Table.Row key={i}>
              <Table.Cell>{o.label}</Table.Cell>
              <Table.Cell textAlign='end' fontFamily='mono' overflowWrap='anywhere' data-testid='raw-total'>
                {o.value}
              </Table.Cell>
            </Table.Row>
          ))}
        </Table.Body>
      </Table.Root>
    </Table.ScrollArea>
  </Stack>
)

/** Groups of `size` (a description's `groupSize`), or one group: a presentation hint only. */
const chunks = <T,>(items: T[], size: number | null): T[][] =>
  size && size < items.length ? Array.from({ length: Math.ceil(items.length / size) }, (_, i) => items.slice(i * size, (i + 1) * size)) : [items]

// Below `sm` the four columns do not fit a phone: each statement becomes a block with its three
// figures labelled under it. The ARIA roles keep it a table once `display` no longer says so.
const STACKED_ROW = { base: 'grid', sm: 'table-row' }
const figure = (label: string) => ({
  role: 'cell',
  'data-label': label,
  display: { base: 'block', sm: 'table-cell' },
  textAlign: { base: 'start', sm: 'end' },
  fontFamily: 'mono',
  borderBottomWidth: { base: 0, sm: '1px' },
  pt: { base: 0, sm: 2 },
  _before: {
    content: 'attr(data-label)',
    display: { base: 'block', sm: 'none' },
    fontFamily: 'body',
    fontSize: 'xs',
    color: 'fg.muted',
  },
}) as const

/** A `yesno` layout: per statement who approved it and the rest of the counted ballots, never a "No" count. */
const Statements = ({ statements, groupSize, title }: { statements: StatementView[]; groupSize: number | null; title: string }) => (
  <Stack gap={4} data-testid='statements'>
    {chunks(statements, groupSize).map((group, g) => (
      <Table.ScrollArea key={g} data-testid='statements-scroll'>
        <Table.Root
          role='table'
          display={{ base: 'block', sm: 'table' }}
          size='sm'
          variant='outline'
          aria-label={groupSize && groupSize < statements.length ? `${title}, statements ${Number(group[0].id) + 1} to ${Number(group[group.length - 1].id) + 1}` : title}
        >
          {/* Kept for screen readers on a phone, where each figure shows its own label instead. */}
          <Table.Header role='rowgroup' srOnly={{ base: true, sm: false }}>
            <Table.Row role='row'>
              <Table.ColumnHeader role='columnheader'>Statement</Table.ColumnHeader>
              <Table.ColumnHeader role='columnheader' textAlign='end'>
                Approved
              </Table.ColumnHeader>
              <Table.ColumnHeader role='columnheader' textAlign='end'>
                {NOT_APPROVED_LABEL}
              </Table.ColumnHeader>
              <Table.ColumnHeader role='columnheader' textAlign='end'>
                Approved by
              </Table.ColumnHeader>
            </Table.Row>
          </Table.Header>
          <Table.Body role='rowgroup' display={{ base: 'block', sm: 'table-row-group' }}>
            {group.map((s) => (
              <Table.Row
                key={s.id}
                role='row'
                display={STACKED_ROW}
                gridTemplateColumns='repeat(3, minmax(0, 1fr))'
                borderBottomWidth={{ base: '1px', sm: 0 }}
                data-testid='statement'
                data-statement={s.id}
              >
                <Table.Cell role='cell' display={{ base: 'block', sm: 'table-cell' }} gridColumn='1 / -1' borderBottomWidth={{ base: 0, sm: '1px' }} pb={{ base: 1, sm: 2 }}>
                  <Text fontWeight='medium' overflowWrap='anywhere'>
                    {s.label}
                  </Text>
                  {s.description && (
                    <Text fontSize='xs' color='fg.muted'>
                      {s.description}
                    </Text>
                  )}
                </Table.Cell>
                <Table.Cell {...figure('Approved')} data-testid='statement-yes'>
                  {decimal(s.yes)}
                </Table.Cell>
                <Table.Cell {...figure(NOT_APPROVED_LABEL)} data-testid='statement-not-approved'>
                  {decimal(s.notApproved)}
                </Table.Cell>
                <Table.Cell {...figure('Approved by')} color='fg.muted' data-testid='statement-share'>
                  {s.share === null ? '—' : percent(s.share * 10_000, 10_000)}
                </Table.Cell>
              </Table.Row>
            ))}
          </Table.Body>
        </Table.Root>
      </Table.ScrollArea>
    ))}
    <Text fontSize='xs' color='fg.muted' data-testid='not-approved-help'>
      Each voter approved any number of the statements. &ldquo;{NOT_APPROVED_LABEL}&rdquo; counts every counted ballot
      that did not approve the statement: a ballot does not tell a rejection from a blank. &ldquo;Approved by&rdquo; is
      the share of the counted ballots.
    </Text>
  </Stack>
)

const Layout = ({ view, title, counted }: { view: LayoutView; title: string; counted: number }) => (
  <Box as='section' aria-label={title} data-testid='layout-result' data-consistent={String(view.consistent)} data-kind={view.kind}>
    <Text as='span' fontSize='xs' color='fg.muted' border='1px solid' borderColor='border.emphasized' borderRadius='full' px={2} py='1px' data-testid='layout-rule'>
      {view.rule}
    </Text>
    {view.consistent && view.kind === 'ranked' && (
      <Text fontSize='sm' mt={2} maxW='2xl' data-testid='points-help'>
        These are points, not votes: each voter put the {view.rows.length} options in order. First choice gets{' '}
        {view.rows.length - 1} points, the next one point fewer, last gets 0; more points = more preferred. Listed by points,
        best first. This is a Borda count: it is not an instant-runoff or a Condorcet result.
      </Text>
    )}
    {view.outcome && (
      <Text fontSize='sm' fontWeight='medium' mt={2} data-testid='layout-outcome'>
        {view.outcome}
      </Text>
    )}
    <Box mt={3}>
      {!view.consistent ? (
        <BrokenTotals view={view} title={title} />
      ) : view.kind === 'yesno' ? (
        <Statements statements={view.statements} groupSize={view.groupSize} title={title} />
      ) : view.kind === 'ranked' ? (
        <ResultBars rows={view.rows} title={title} unit={POINTS} showShares={false} leaderLabel='Most points' />
      ) : (
        // A voter of a multiple-choice ballot picks several options, so shares are of the ballots.
        <ResultBars rows={view.rows} title={title} total={view.kind === 'multiple' ? counted : undefined} />
      )}
      {view.consistent && view.kind === 'multiple' && (
        <Text fontSize='xs' color='fg.muted' mt={3}>
          Voters could pick more than one option, so each percentage is the share of voters who picked that option.
          Together they can add up to more than 100%. How many ballots picked none is not known: the count only has the
          totals per option.
        </Text>
      )}
    </Box>
  </Box>
)

const TRUST_LOOK: Record<'good' | 'warning' | 'neutral', { icon: IconType; color: VizColor }> = {
  good: { icon: LuBadgeCheck, color: 'good' },
  warning: { icon: LuTriangleAlert, color: 'warning' },
  neutral: { icon: LuCircleDashed, color: 'neutral' },
}

interface TrustRowProps {
  tone: keyof typeof TRUST_LOOK
  icon?: IconType
  /** What the row is about, and where it stands: "The count" and "checked". */
  topic: string
  status: string
  children: ReactNode
  'data-testid'?: string
}

const TrustRow = ({ tone, icon, topic, status, children, 'data-testid': testId }: TrustRowProps) => {
  const Icon = icon ?? TRUST_LOOK[tone].icon
  return (
    <Flex as='li' align='flex-start' gap={3} data-testid={testId} data-tone={tone}>
      <Box fontSize='20px' lineHeight={1} mt='2px' style={{ color: vizVar(TRUST_LOOK[tone].color) }} aria-hidden>
        <Icon />
      </Box>
      <Box minW={0}>
        <Text fontSize='xs' color='fg.muted' textTransform='uppercase' letterSpacing='wide'>
          {topic} ·{' '}
          <Text as='span' color='fg' fontWeight='bold'>
            {status}
          </Text>
        </Text>
        {children}
      </Box>
    </Flex>
  )
}

const SHORT: Record<'proven' | 'checked' | 'self' | 'none', string> = {
  proven: 'In short: the count adds up, and every ballot carries a proof that it followed the rules.',
  checked: 'In short: the count adds up. The ballot proofs were not checked in this browser.',
  self: 'In short: not independently checked yet.',
  none: 'In short: the count is not checked yet.',
}

/**
 * What a reader can rely on, in one box: the count and the ballots are two separate questions, so
 * a checked count never reads as a proof of the ballots.
 */
const TrustSummary = ({ mark, checking, waitsForReader, proofsChecked }: { mark: ResultMark; checking?: boolean; waitsForReader?: boolean; proofsChecked?: boolean }) => (
  <Box border='1px solid' borderColor='border.emphasized' borderRadius='md' p={4} data-testid='result-trust' aria-live='polite'>
    <Text fontWeight='bold' data-testid='trust-short'>
      {checking && !mark ? 'Your browser is checking the count now…' : SHORT[mark === 'checked' && proofsChecked ? 'proven' : (mark ?? 'none')]}
    </Text>
    <Stack as='ul' listStyleType='none' m={0} p={0} mt={3} gap={3}>
      {mark === 'checked' ? (
        <TrustRow tone='good' topic='The count' status='checked' data-testid='result-mark'>
          <Text fontSize='sm' fontWeight='medium'>
            Results {TEXT.checked}.
          </Text>
          <Text fontSize='sm' color='fg.muted'>
            Your browser added up the ballots in the public log again and got the numbers below.
          </Text>
        </TrustRow>
      ) : mark === 'self' ? (
        <TrustRow tone='neutral' icon={LuScale} topic='The count' status='not independently checked' data-testid='result-mark'>
          <Text fontSize='sm'>
            These results are {TEXT.self}. Add a <Term id='trusted-wardens'>trusted wardens list</Term> for a real check.
          </Text>
        </TrustRow>
      ) : (
        <TrustRow tone='neutral' topic='The count' status={checking ? 'being checked now' : 'not checked yet'} data-testid='count-unchecked'>
          <Text fontSize='sm'>
            The numbers below are what the <Term id='hub'>hub</Term>, the server that collects the ballots, reports.{' '}
            {checking
              ? 'Your browser is adding them up again from the public log: this line changes when it is done.'
              : waitsForReader
                ? 'This election is too large to check without asking: press “Verify this election” and your browser adds them up again.'
                : 'Use “Check it yourself” on this page and your browser adds them up again.'}
          </Text>
        </TrustRow>
      )}
      <TrustRow
        tone={proofsChecked ? 'good' : 'neutral'}
        topic='Each ballot'
        status={proofsChecked ? 'proofs checked here' : 'carries a proof, not checked here'}
        data-testid='ballots-proven'
      >
        <Text fontSize='sm'>
          Every ballot proves that it follows the <Term id='ballot-rules'>ballot rules</Term>, without showing the vote.
          The hub and every warden checked each proof when the ballot arrived.
        </Text>
      </TrustRow>
    </Stack>
  </Box>
)

export interface ResultBlockProps {
  election: Pick<ElectionDetail, 'state' | 'failure'>
  /** The checked description. Absent, or one that does not open: fields have no names. */
  doc?: Pick<MetadataDocument, 'metadata' | 'layout'>
  /** The totals to show, in packed lanes: the hub's, or the check's once a check passed. */
  tally: string[] | null
  /** `tally` read per field of the layout; `undefined` while it is decoded or when it cannot be. */
  result?: LayoutResult
  decoding?: boolean
  /** `tally` as ballot fields, for an election whose fields have no names. */
  fields: FieldTally
  /** Ballots in the count, when known. */
  counted?: number | null
  mark: ResultMark
  /** A check is running now. */
  checking?: boolean
  /** The election is too large to be checked unasked: the reader has to start the check. */
  waitsForReader?: boolean
  /** A passed check computed other totals than the hub reports. */
  differs?: boolean
  /** A passed check in this browser checked every ballot proof. */
  proofsChecked?: boolean
  /** The description is of other params than the check authenticated: its reading is withheld. */
  paramsMismatch?: boolean
}

/**
 * The one place an election's totals are drawn. A check never adds a second copy: it changes the
 * mark on this block, and its numbers replace the hub's here when they differ.
 */
export const ResultBlock = ({ election, doc, tally, result, decoding, fields, counted, mark, checking, waitsForReader, differs, proofsChecked, paramsMismatch }: ResultBlockProps) => {
  const finished = election.state === 'finished'
  const metadata = doc?.metadata
  const view = doc && result ? layoutView(doc, result, finished) : undefined
  return (
    <Box
      as='section'
      aria-label='Results'
      bg='bg.panel'
      border='1px solid'
      borderColor='border'
      borderRadius='lg'
      p={{ base: 4, md: 6 }}
      minW={0}
      data-testid='result-block'
      data-mark={mark ?? 'none'}
      data-source={mark ? 'check' : 'hub'}
    >
      <Flex justify='space-between' align='center' gap={3} wrap='wrap' mb={4}>
        <Flex align='center' gap={2}>
          <Box boxSize='8px' borderRadius='full' bg='signal' flexShrink={0} aria-hidden />
          <Heading as='h2' size='lg'>
            Results
          </Heading>
        </Flex>
        {tally && !mark && <HubSays tail={checking ? ', being checked now' : ', not checked yet'} />}
      </Flex>

      <Stack gap={5}>
        {tally !== null && <TrustSummary mark={mark} checking={checking} waitsForReader={waitsForReader} proofsChecked={proofsChecked} />}
        {paramsMismatch && (
          <Box data-testid='params-mismatch'>
            <Notice status='error' title='The description does not match the checked election'>
              This hub served the description with other election settings than the ones your browser checked, so the
              checked totals are not read per option here. They are listed by ballot field below.
            </Notice>
          </Box>
        )}
        {differs && (
          <Notice status='error' title='The hub reported other totals'>
            The numbers shown here are the ones your browser computed from the counted ballots. Do not rely on what this
            hub publishes.
          </Notice>
        )}

        {tally === null ? (
          election.state === 'failed' ? (
            <EmptyState
              py={6}
              title='No results: the election failed'
              hint={`Reason: ${failureLabel(election.failure) ?? 'unknown'}. A failed election is never counted again. The organizer has to create a new one.`}
            />
          ) : (
            <EmptyState py={6} title='No results yet' hint={WAITING[election.state] ?? 'The election has not finished.'} />
          )
        ) : view && metadata && !paramsMismatch ? (
          <Layout view={view} title={metadata.title} counted={counted ?? 0} />
        ) : decoding ? (
          <Stack gap={3} role='status' aria-busy='true' aria-label='Reading the results'>
            <Skeleton height='28px' />
            <Skeleton height='28px' />
          </Stack>
        ) : (
          <Box data-testid='raw-fields'>
            <Text fontSize='sm' color='fg.muted' mb={3}>
              {metadata
                ? 'These totals could not be matched to the options, so they are listed by ballot field.'
                : 'The options have no names here, so the totals are listed by ballot field. Field 0 is the first box of the ballot, and what each one means is up to the organizer.'}
            </Text>
            <TallyView
              tally={tally}
              fields={fields}
              label={mark ? 'Tally computed by the check' : 'Tally reported by the hub'}
              lanesLabel={mark ? 'Packed lanes computed by the check' : 'Packed lanes reported by the hub'}
              decodedNote={
                mark === 'checked'
                  ? 'Decoded from the packed lanes with the policy bound to the parameters this check authenticated.'
                  : 'Decoded from the packed lanes with the policy this hub serves.'
              }
            />
          </Box>
        )}

        {tally !== null && typeof counted === 'number' && (
          <Text fontSize='sm' color='fg.muted' data-testid='counted-line'>
            <Text as='span' fontFamily='mono' fontWeight='medium' color='fg'>
              {plural(counted, 'ballot')}
            </Text>{' '}
            in the count: each voter&rsquo;s latest ballot, minus the <Term id='excluded'>excluded</Term> ones.
          </Text>
        )}

        {metadata?.access === 'open' && (
          <Notice status='warning' title='Open poll: read these results as informal'>
            Anyone with the link could vote, and one person could vote several times from different browsers (
            <Term id='open-mode'>open mode</Term>). Nobody was identified.
          </Notice>
        )}
      </Stack>
    </Box>
  )
}
