import { Box, Flex, Tag, Text } from '@chakra-ui/react'
import { ElectionStateTag, HashDisplay, Notice, PageHeader, RelativeTime, utc } from '@vocdoni/wardens-ui'
import { LuBadgeCheck, LuCalendarClock } from 'react-icons/lu'
import type { MetadataState } from '~api/hooks'
import { ElectionBreadcrumb } from '~components/election/ElectionChrome'
import { electionName, electionTell, LAYOUT_NAMES, TEXT } from '~election/present'
import type { ElectionDetail } from '~types/api'

const LOCAL = new Intl.DateTimeFormat('en-GB', { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' })

/** A time on the reader's own clock, said so: UTC alone leaves a reader to do the sum. */
const Local = ({ value }: { value: string | number }) => (
  <Text as='span' color='fg.muted' data-testid='local-time'>
    {' '}
    · {LOCAL.format(new Date(value))} your time
  </Text>
)

/** When people can vote, in words: the signed window against the reader's clock. */
const Window = ({ election, now = Date.now() }: { election: ElectionDetail; now?: number }) => {
  const start = Date.parse(election.start)
  const end = Date.parse(election.end)
  // An election can close before its signed end: the hub's own time for it, when it keeps one.
  const closedAt = election.timeline?.find((s) => s.step === 'closing')?.at ?? (now >= end ? end : undefined)
  const text =
    election.state === 'key_ceremony' || now < start ? (
      <>
        Voting opens <RelativeTime value={election.start} /> ({utc(election.start)}) and runs until {utc(election.end)}
      </>
    ) : election.state === 'ready' ? (
      <>
        Voting until {utc(election.end)} (<RelativeTime value={election.end} />)
        <Local value={election.end} />
      </>
    ) : closedAt !== undefined ? (
      <>
        Voting closed <RelativeTime value={closedAt} /> ({utc(new Date(closedAt).toISOString())})
        <Local value={closedAt} />
      </>
    ) : (
      'Voting has closed'
    )
  return (
    <Flex align='center' gap={2} fontSize='md' data-testid='voting-window'>
      <Box color='fg.muted' lineHeight={1} aria-hidden>
        <LuCalendarClock />
      </Box>
      <Text>{text}</Text>
    </Flex>
  )
}

interface Props {
  election: ElectionDetail
  metadata: MetadataState
}

/**
 * The election's name, state and dates, and what the organizer wrote about it. Only a description
 * that opens against the election id is shown; the hub's own `title` is never used here.
 */
export const ElectionHeader = ({ election, metadata }: Props) => {
  const doc = metadata.status === 'ok' ? metadata.doc.metadata : undefined
  const kind = metadata.status === 'ok' ? metadata.doc.layout.kind : undefined
  return (
    <Box>
      <PageHeader
        breadcrumb={<ElectionBreadcrumb />}
        title={
          <span data-testid='election-title' data-titled={String(Boolean(doc))}>
            {electionName(election.electionId, doc?.title)}
          </span>
        }
        badges={
          <>
            <ElectionStateTag state={election.state} failure={election.failure} />
            {/* Beside the state at every width: after the id it was the last thing a phone reader got to. */}
            {kind && (
              <Tag.Root colorPalette='gray' variant='outline' data-testid='election-layout' data-kind={kind}>
                <Tag.Label>{LAYOUT_NAMES[kind]}</Tag.Label>
              </Tag.Root>
            )}
          </>
        }
        subtitle={<Window election={election} />}
      />
      <Flex align='center' gap={2} mt={-3} mb={4} fontSize='sm' color='fg.muted' wrap='wrap' data-testid='election-identity'>
        <Text color='fg' fontWeight='medium'>
          {electionTell(election).when}
        </Text>
        <Text>· Election id</Text>
        <HashDisplay value={election.electionId} copyLabel='Election id' left={12} right={8} />
      </Flex>
      {metadata.status === 'mismatch' && (
        <Notice status='warning' title={TEXT.mismatch}>
          The hub holds a text for this election that is not the one its id was made from, so it is not shown. The
          election is named by its id and its options by their field numbers.
        </Notice>
      )}
      {doc && (
        <Box borderLeft='3px solid' borderColor='border.emphasized' pl={4} data-testid='election-description'>
          {doc.description && (
            <Text whiteSpace='pre-wrap' overflowWrap='anywhere' maxW='3xl'>
              {doc.description}
            </Text>
          )}
          <Flex align='flex-start' gap={1.5} mt={doc.description ? 2 : 0} fontSize='xs' color='fg.muted' data-testid='description-source'>
            <Box fontSize='14px' lineHeight={1} mt='1px' aria-hidden>
              <LuBadgeCheck />
            </Box>
            <Text>
              This text was {TEXT.organizer}.
            </Text>
          </Flex>
        </Box>
      )}
    </Box>
  )
}
