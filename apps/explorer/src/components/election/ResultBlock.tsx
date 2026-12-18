import { Box, Flex, Heading, Skeleton, Stack, Table, Text } from '@chakra-ui/react'
import type { ElectionMetadata, QuestionResult } from '@vocdoni/wardens-sdk'
import { EmptyState, failureLabel, Notice, plural, ResultBars, Term, vizVar, type VizColor } from '@vocdoni/wardens-ui'
import type { ReactNode } from 'react'
import type { IconType } from 'react-icons'
import { LuBadgeCheck, LuCircleDashed, LuScale, LuTriangleAlert } from 'react-icons/lu'
import type { FieldTally } from '~api/hooks'
import { TallyView } from '~components/election/TallyView'
import { HubSays } from '~components/shared/HubSays'
import { questionViews, TEXT, type QuestionView, type ResultMark } from '~election/present'
import type { ElectionDetail } from '~types/api'

const WAITING: Record<string, string> = {
  key_ceremony: 'The wardens are still preparing their keys. Voting has not opened.',
  ready: 'Voting is open. Nobody can see any totals until it closes, not even the wardens.',
  closing: 'Voting has closed. The wardens are agreeing on which ballots count.',
  tallying: 'The wardens are adding up their shares. The totals appear once enough of them have published theirs.',
}

const POINTS = { one: 'point', many: 'points' }

/** A question whose totals fail the sum checks: the exact numbers, no bars, no shares, no leader. */
const BrokenTotals = ({ view }: { view: QuestionView }) => (
  <Stack gap={3} data-testid='broken-totals'>
    <Notice status='warning' title={TEXT.inconsistent}>
      The numbers below are what the wardens opened, shown exactly. They cannot be read as votes.
    </Notice>
    <Table.ScrollArea>
      <Table.Root size='sm' variant='outline' aria-label={`${view.title}: reported totals`}>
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

const Question = ({ view, index, counted, many }: { view: QuestionView; index: number; counted: number; many: boolean }) => (
  <Box as='section' data-testid='question' data-consistent={String(view.consistent)} data-type={view.type}>
    <Flex align='baseline' gap={2} wrap='wrap'>
      <Heading as='h3' size='md' overflowWrap='anywhere'>
        {many && (
          <Text as='span' fontFamily='mono' color='fg.muted' mr={2}>
            {index + 1}.
          </Text>
        )}
        {view.title}
      </Heading>
      <Text fontSize='xs' color='fg.muted' border='1px solid' borderColor='border.emphasized' borderRadius='full' px={2} py='1px'>
        {view.rule}
      </Text>
    </Flex>
    {view.description && (
      <Text fontSize='sm' color='fg.muted' mt={1} whiteSpace='pre-wrap' overflowWrap='anywhere'>
        {view.description}
      </Text>
    )}
    {view.consistent && view.type === 'ranked' && (
      <Text fontSize='sm' mt={2} maxW='2xl' data-testid='points-help'>
        These are points, not votes: each voter put the {view.rows.length} options in order. First choice gets{' '}
        {view.rows.length - 1} points, the next one point fewer, last gets 0; more points = more preferred. Listed by
        points, best first.
      </Text>
    )}
    {view.outcome && (
      <Text fontSize='sm' fontWeight='medium' mt={2} data-testid='question-outcome'>
        {view.outcome}
      </Text>
    )}
    <Box mt={3}>
      {!view.consistent ? (
        <BrokenTotals view={view} />
      ) : view.type === 'ranked' ? (
        <ResultBars rows={view.rows} title={view.title} unit={POINTS} showShares={false} leaderLabel='Most points' />
      ) : (
        // A voter of a multiple-choice question picks several options, so shares are of the ballots.
        <ResultBars rows={view.rows} title={view.title} total={view.type === 'multiple' ? counted : undefined} />
      )}
      {view.consistent && view.type === 'multiple' && (
        <Text fontSize='xs' color='fg.muted' mt={3}>
          Voters could pick more than one option, so each percentage is the share of voters who picked that option.
          Together they add up to more than 100%.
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

const SHORT: Record<'checked' | 'self' | 'none', [stock: string, verified: string]> = {
  checked: [
    'In short: the count adds up, but nothing proves that each ballot followed the rules.',
    'In short: the count adds up, and every ballot carries a proof that it followed the rules.',
  ],
  self: [
    'In short: not independently checked, and nothing proves that each ballot followed the rules.',
    'In short: not independently checked yet.',
  ],
  none: [
    'In short: the count is not checked yet, and nothing proves that each ballot followed the rules.',
    'In short: the count is not checked yet.',
  ],
}

/**
 * What a reader can rely on, in one box: the count and the ballots are two separate questions, so
 * a checked count never reads as a proof of the ballots, nor the stock warning as a failed check.
 */
const TrustSummary = ({ mark, verified, checking, waitsForReader }: { mark: ResultMark; verified: boolean; checking?: boolean; waitsForReader?: boolean }) => (
  <Box border='1px solid' borderColor='border.emphasized' borderRadius='md' p={4} data-testid='result-trust' aria-live='polite'>
    <Text fontWeight='bold' data-testid='trust-short'>
      {checking && !mark ? 'Your browser is checking the count now…' : SHORT[mark ?? 'none'][verified ? 1 : 0]}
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
      {verified ? (
        <TrustRow tone='good' topic='Each ballot' status='carries a proof' data-testid='ballots-proven'>
          <Text fontSize='sm'>
            This is a <Term id='verified'>verified election</Term>: every ballot proves that it follows the{' '}
            <Term id='ballot-rules'>ballot rules</Term>, without showing the vote.
          </Text>
        </TrustRow>
      ) : (
        <TrustRow tone='warning' topic='Each ballot' status='not proven' data-testid='ballots-unproven'>
          <Text fontSize='sm' fontWeight='medium'>
            {TEXT.stock}
          </Text>
          <Text fontSize='sm' color='fg.muted'>
            This is a <Term id='stock'>stock election</Term>, the basic kind: each voter&rsquo;s app is trusted to fill in
            the ballot by the <Term id='ballot-rules'>ballot rules</Term>, for example to pick no more options than
            allowed. Nobody can check that afterwards, in any way.
          </Text>
        </TrustRow>
      )}
    </Stack>
  </Box>
)

export interface ResultBlockProps {
  election: Pick<ElectionDetail, 'state' | 'failure' | 'verified'>
  /** The checked description. Absent, or one that does not open: fields have no names. */
  metadata?: ElectionMetadata
  /** The totals to show: the hub's, or the check's once a check passed. */
  tally: string[] | null
  /** `tally` read by question; `undefined` while it is decoded or when it cannot be. */
  results?: QuestionResult[]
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
}

/**
 * The one place an election's totals are drawn. A check never adds a second copy: it changes the
 * mark on this block, and its numbers replace the hub's here when they differ.
 */
export const ResultBlock = ({ election, metadata, tally, results, decoding, fields, counted, mark, checking, waitsForReader, differs }: ResultBlockProps) => {
  const finished = election.state === 'finished'
  const views = metadata && results ? questionViews(metadata, results, finished) : undefined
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
        {tally !== null && <TrustSummary mark={mark} verified={election.verified} checking={checking} waitsForReader={waitsForReader} />}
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
        ) : views ? (
          <Stack gap={8} separator={<Box borderTop='1px solid' borderColor='border.muted' />}>
            {views.map((view, i) => (
              <Question key={i} view={view} index={i} counted={counted ?? 0} many={views.length > 1} />
            ))}
          </Stack>
        ) : decoding ? (
          <Stack gap={3} aria-busy='true' aria-label='Reading the results'>
            <Skeleton height='28px' />
            <Skeleton height='28px' />
          </Stack>
        ) : (
          <Box data-testid='raw-fields'>
            <Text fontSize='sm' color='fg.muted' mb={3}>
              {metadata
                ? 'These totals could not be matched to the questions, so they are listed by ballot field.'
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

        {/* With totals on the page the same sentence sits in the box above them. */}
        {!election.verified && tally === null && (
          <Notice status='warning' title={TEXT.stock}>
            This is a <Term id='stock'>stock election</Term>, the basic kind: nothing proves that each ballot followed the{' '}
            <Term id='ballot-rules'>ballot rules</Term>.
          </Notice>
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
