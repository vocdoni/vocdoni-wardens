import { Box, chakra, Text } from '@chakra-ui/react'
import type { ReactNode } from 'react'
import { LuCheck } from 'react-icons/lu'

// The chosen card: the accent line doubled by a ring, so it reads 2px without moving the layout.
const card = {
  display: 'flex',
  alignItems: 'flex-start',
  gap: 3,
  w: 'full',
  minH: '56px',
  py: 3,
  px: 4,
  textAlign: 'left',
  borderRadius: 'lg',
  border: '1px solid',
  borderColor: 'border.emphasized',
  bg: 'bg.panel',
  cursor: 'pointer',
  transition: 'border-color 0.15s ease, box-shadow 0.15s ease, background-color 0.15s ease',
  _hover: { borderColor: 'fg.subtle' },
  '&[data-state=checked]': {
    borderColor: 'primary',
    boxShadow: '0 0 0 1px var(--chakra-colors-primary)',
    bg: 'primary/8',
  },
  '&[data-locked]': { cursor: 'not-allowed', color: 'fg.subtle', _hover: { borderColor: 'border.emphasized' } },
  '&[data-quiet]:not([data-state=checked])': { color: 'fg.muted', borderStyle: 'dashed' },
  '&:has(input:focus-visible), &:focus-visible': {
    outline: '2px solid',
    outlineColor: 'primary',
    outlineOffset: '2px',
  },
} as const

const Body = ({ title, description, checked }: { title: string; description?: string; checked: boolean }) => (
  <Box minW={0} pt='1px'>
    <Text fontWeight={checked ? 'bold' : 'medium'} overflowWrap='anywhere' data-option-label>
      {title}
    </Text>
    {description && (
      <Text fontSize='sm' color='fg.muted' mt={0.5} whiteSpace='pre-wrap' overflowWrap='anywhere'>
        {description}
      </Text>
    )}
  </Box>
)

/** The radio or checkbox drawn on a card: 22px, filled with a tick when chosen. */
const Mark = ({ round, checked }: { round: boolean; checked: boolean }) => (
  <Box
    as='span'
    aria-hidden
    display='flex'
    alignItems='center'
    justifyContent='center'
    flexShrink={0}
    boxSize='22px'
    mt='1px'
    borderRadius={round ? 'full' : 'xs'}
    border='1.5px solid'
    borderColor={checked ? 'primary' : 'fg.subtle'}
    bg={checked ? 'primary' : 'transparent'}
    color='bg.panel'
    fontSize='14px'
  >
    {checked && <LuCheck strokeWidth={3} />}
  </Box>
)

interface ChoiceProps {
  type: 'radio' | 'checkbox'
  /** Groups the radios of one question. */
  name: string
  title: string
  description?: string
  checked: boolean
  /** A multiple choice question that is full: this option cannot be added. */
  locked?: boolean
  /** The blank vote: drawn quieter than the real options. */
  quiet?: boolean
  disabled?: boolean
  onChange: () => void
}

/** One option of a single or multiple choice question: the whole card is the control. */
export const ChoiceCard = ({ type, name, title, description, checked, locked, quiet, disabled, onChange }: ChoiceProps) => (
  <chakra.label
    css={card}
    data-state={checked ? 'checked' : undefined}
    data-locked={locked || disabled ? '' : undefined}
    data-quiet={quiet ? '' : undefined}
    data-testid='option-card'
  >
    <chakra.input
      type={type}
      name={name}
      checked={checked}
      disabled={disabled || locked}
      onChange={onChange}
      position='absolute'
      opacity={0}
      boxSize='1px'
    />
    <Mark round={type === 'radio'} checked={checked} />
    <Body title={title} description={description} checked={checked} />
  </chakra.label>
)

/** The position before a ranked option: filled once given, the next free one ringed until then. */
export const RankBadge = ({ value, set }: { value: ReactNode; set: boolean }) => (
  <Box
    as='span'
    aria-hidden
    display='flex'
    alignItems='center'
    justifyContent='center'
    flexShrink={0}
    boxSize='32px'
    borderRadius='xs'
    fontFamily='mono'
    fontSize='sm'
    fontWeight={set ? 'bold' : 'normal'}
    border='1.5px solid'
    borderColor={set ? 'primary' : 'border.emphasized'}
    bg={set ? 'primary' : 'transparent'}
    color={set ? 'bg.panel' : 'fg.subtle'}
    data-testid='rank-badge'
  >
    {value}
  </Box>
)

interface RankProps {
  title: string
  description?: string
  /** 1-based position, or nothing while the option is not ranked. */
  rank?: number
  /** The position a tap would give. */
  next: number
  disabled?: boolean
  onTap: () => void
}

/** One option of a ranked question: a tap gives it the next position, a second tap takes it back. */
export const RankCard = ({ title, description, rank, next, disabled, onTap }: RankProps) => (
  <chakra.button
    type='button'
    css={{ ...card, alignItems: 'center' }}
    data-state={rank ? 'checked' : undefined}
    data-locked={disabled ? '' : undefined}
    data-testid='option-card'
    aria-pressed={Boolean(rank)}
    aria-label={rank ? `${title}, position ${rank}. Tap to remove it from your ranking.` : `${title}, not ranked. Tap to give it position ${next}.`}
    disabled={disabled}
    onClick={onTap}
  >
    <RankBadge value={rank ?? next} set={Boolean(rank)} />
    <Body title={title} description={description} checked={Boolean(rank)} />
  </chakra.button>
)
