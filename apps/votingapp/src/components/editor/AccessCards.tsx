import { Box, chakra, Flex, Stack, Text } from '@chakra-ui/react'
import type { AccessMode } from '@vocdoni/wardens-sdk'
import type { ReactNode } from 'react'
import { LuGlobe, LuLink, LuMail } from 'react-icons/lu'
import type { GateOffer } from '~config/gate'

export const EMAIL_WARNING =
  'In e-mail mode your browser, the gate (in memory) and the mail provider (which keeps sent mail) all see every voter’s key: any of them can cast or replace that voter’s ballot, and none can read a ballot.'
export const OPEN_WARNING =
  'The robot check slows automation, it identifies nobody. One person can vote many times from many browsers, and a script can take every one of the places so that later voters are refused. Open mode is for informal polls only.'
export const LINKS_WARNING =
  'Your browser makes every voter’s key and keeps it, so whoever uses this browser could cast or replace their ballots. Send each link privately: whoever holds a link can vote with it.'

const MODES: { mode: AccessMode; icon: ReactNode; label: string; hint: string; warning: string }[] = [
  { mode: 'links', icon: <LuLink />, label: 'Personal links', hint: 'You get one private link per voter and hand them out yourself.', warning: LINKS_WARNING },
  { mode: 'email', icon: <LuMail />, label: 'E-mail invitations', hint: 'Each voter receives their private link by e-mail.', warning: EMAIL_WARNING },
  { mode: 'open', icon: <LuGlobe />, label: 'Open link', hint: 'One link for everyone. Anyone who has it can vote after a robot check.', warning: OPEN_WARNING },
]

interface Props {
  value: AccessMode
  /** Why a gate mode is not offered here. */
  offer: GateOffer
  onChange: (mode: AccessMode) => void
  /** The voters input of the chosen mode, shown inside its card. */
  children: ReactNode
}

/** How voters reach the ballot: three cards, each with what it costs in plain words. */
export const AccessCards = ({ value, offer, onChange, children }: Props) => (
  <Stack gap={2.5} role='radiogroup' aria-label='Who can vote'>
    {MODES.map((m) => {
      const refusal = m.mode === 'email' ? offer.email : m.mode === 'open' ? offer.open : undefined
      const checked = value === m.mode
      return (
        <Box
          key={m.mode}
          borderRadius='md'
          border='1px solid'
          borderColor={checked ? 'primary' : 'border.emphasized'}
          boxShadow={checked ? '0 0 0 1px var(--chakra-colors-primary)' : undefined}
          bg={checked ? 'primary/8' : 'transparent'}
          data-testid={`access-${m.mode}`}
          data-state={checked ? 'checked' : undefined}
          data-refused={refusal ? '' : undefined}
        >
          <chakra.button
            type='button'
            role='radio'
            aria-checked={checked}
            aria-label={m.label}
            disabled={Boolean(refusal)}
            onClick={() => onChange(m.mode)}
            w='full'
            textAlign='left'
            p={3}
            borderRadius='md'
            cursor={refusal ? 'not-allowed' : 'pointer'}
            _focusVisible={{ outline: '2px solid', outlineColor: 'primary', outlineOffset: '2px' }}
          >
            <Flex align='center' gap={2} fontWeight={checked ? 'bold' : 'medium'} fontSize='sm' color={refusal ? 'fg.subtle' : 'fg'}>
              <Box color={checked ? 'primary' : 'fg.muted'} fontSize='16px' aria-hidden>
                {m.icon}
              </Box>
              {m.label}
            </Flex>
            <Text fontSize='xs' color={refusal ? 'fg.subtle' : 'fg.muted'} mt={1}>
              {m.hint}
            </Text>
            {refusal && (
              <Text fontSize='xs' color='fg.muted' mt={1.5} data-testid='access-refusal'>
                Not available: {refusal}
              </Text>
            )}
          </chakra.button>
          {checked && (
            <Box px={3} pb={3}>
              {children}
              <Text fontSize='xs' color='fg.muted' mt={3} pt={3} borderTop='1px solid' borderColor='border' data-testid='access-warning'>
                {m.warning}
              </Text>
            </Box>
          )}
        </Box>
      )
    })}
  </Stack>
)
