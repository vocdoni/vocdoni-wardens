import { Box, Popover, Portal, Tag, chakra } from '@chakra-ui/react'
import type { ElectionState } from '@vocdoni/wardens-sdk'
import type { ReactNode } from 'react'

/** This app's words for the protocol's terms, each with the technical name a reader may meet elsewhere. */
export const PLAIN = {
  wardens: {
    term: 'Wardens',
    definition:
      'Independent guardians who each hold a share of every sealed ballot: separate computers run by different parties. None of them can open a ballot alone, and together they only ever open the totals.',
  },
  service: {
    term: 'Voting service',
    definition: 'The server that receives the sealed ballots and keeps the public list of them. The explorer calls it the hub. It cannot read a ballot.',
  },
  'invitation-service': {
    term: 'Invitation service',
    definition: 'The server that sends the invitation e-mails and runs the robot check of open votes, called the gate. It cannot read a ballot.',
  },
  setup: {
    term: 'Getting ready',
    definition:
      'Before voting opens, every warden makes a fresh key for this vote, so that ballots can be sealed. This is called the key ceremony and takes under a minute.',
  },
  code: {
    term: 'Verification code',
    definition:
      'A code you get after voting. With it you can check later that your sealed ballot arrived and whether it is the one that counts. It does not show how you voted.',
  },
  counts: {
    term: 'The vote that counts',
    definition: 'You can vote again while voting is open. Only your last vote is counted, and the earlier ones are marked as replaced.',
  },
  basic: {
    term: 'Basic vote',
    definition:
      'The simple kind of vote, called a stock election. Nobody can see inside a sealed ballot, and here nothing proves that each one was filled in by the rules, so the result relies on the voters using an honest app.',
  },
  'test-network': {
    term: 'Test network',
    definition: 'Servers set up to try the system out. They can be reset at any time, and nobody promises to keep them running.',
  },
  'robot-check': {
    term: 'Robot check',
    definition:
      'A short puzzle that your device solves by itself, with nothing for you to do. It slows down programs that try to vote many times. It does not find out who you are.',
  },
  'trusted-list': {
    term: 'List of trusted wardens',
    definition:
      'The wardens this site accepts. The site checks what the voting service (the hub) says against this list, so the service cannot swap in wardens of its own.',
  },
  'voter-key': {
    term: 'Voter’s key',
    definition: 'The secret part of a voter’s link. Whoever has it can vote as that voter, but cannot read a vote already sent.',
  },
  threshold: {
    term: 'Wardens needed to open the totals',
    definition: 'How many wardens must work together to open the totals, called the threshold. A smaller group can open nothing, and no group can open a single ballot.',
  },
  quorum: {
    term: 'Wardens needed to store a ballot',
    definition: 'How many wardens must confirm they stored a ballot before it is accepted, called the quorum.',
  },
} as const satisfies Record<string, { term: string; definition: string }>

export type PlainId = keyof typeof PLAIN

/** Plain words with a dotted underline that open their definition, as `Term` does for the shared glossary. */
export const Plain = ({ id, children }: { id: PlainId; children?: ReactNode }) => {
  const entry = PLAIN[id]
  return (
    <Popover.Root lazyMount unmountOnExit positioning={{ placement: 'top' }}>
      <Popover.Trigger asChild>
        <chakra.button
          type='button'
          data-glossary={id}
          display='inline'
          p={0}
          bg='transparent'
          color='inherit'
          font='inherit'
          textAlign='inherit'
          cursor='help'
          textDecoration='underline dotted'
          textDecorationThickness='1.5px'
          textUnderlineOffset='0.2em'
          borderRadius='xxs'
          _hover={{ textDecorationStyle: 'solid' }}
          _focusVisible={{ outline: '2px solid', outlineColor: 'primary', outlineOffset: '2px' }}
        >
          {children ?? entry.term}
        </chakra.button>
      </Popover.Trigger>
      <Portal>
        <Popover.Positioner>
          <Popover.Content width={{ base: 'calc(100vw - 32px)', sm: '320px' }} data-testid='glossary-popover'>
            <Popover.Arrow />
            <Popover.Body p={3}>
              <Popover.Title fontWeight='bold' fontSize='sm'>
                {entry.term}
              </Popover.Title>
              <Popover.Description fontSize='sm' color='fg.muted' mt={1}>
                {entry.definition}
              </Popover.Description>
            </Popover.Body>
          </Popover.Content>
        </Popover.Positioner>
      </Portal>
    </Popover.Root>
  )
}

/** The exact wording behind a plain sentence. A native disclosure: the text stays in the page while closed. */
export const Detail = ({ summary = 'The exact detail', children, testId }: { summary?: string; children: ReactNode; testId?: string }) => (
  <chakra.details mt={2} fontSize='xs' color='fg.muted'>
    <chakra.summary cursor='pointer' textDecoration='underline' textUnderlineOffset='0.2em' w='fit-content'>
      {summary}
    </chakra.summary>
    <Box mt={1.5} data-testid={testId}>
      {children}
    </Box>
  </chakra.details>
)

const STATES: Record<ElectionState, { label: string; palette: 'green' | 'orange' | 'blue' | 'red' }> = {
  key_ceremony: { label: 'Getting ready', palette: 'orange' },
  ready: { label: 'Voting open', palette: 'green' },
  closing: { label: 'Counting', palette: 'blue' },
  tallying: { label: 'Counting', palette: 'blue' },
  finished: { label: 'Finished', palette: 'green' },
  failed: { label: 'Failed', palette: 'red' },
}

/** Where a vote stands, in an organizer's words. */
export const StateBadge = ({ state }: { state: ElectionState }) => (
  <Tag.Root colorPalette={STATES[state].palette} size='sm' data-testid='state-badge' data-state={state}>
    <Tag.Label>{STATES[state].label}</Tag.Label>
  </Tag.Root>
)
