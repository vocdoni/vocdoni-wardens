import { Box, Button, chakra, Flex, IconButton, Input, SimpleGrid, Stack, Switch, Text } from '@chakra-ui/react'
import type { LayoutKind } from '@vocdoni/wardens-sdk'
import type { ReactNode } from 'react'
import { LuCircleDot, LuListChecks, LuListOrdered, LuPlus, LuSquareCheck, LuX } from 'react-icons/lu'
import { addOption, clampLimits, itemWord, maxOptions, MIN_OPTIONS, removeOption, setLimit, type BallotDraft } from '~pages/draft'

const LAYOUTS: { layout: LayoutKind; label: string; hint: string; icon: ReactNode }[] = [
  { layout: 'single', label: 'Single choice', hint: 'Each voter picks one option.', icon: <LuCircleDot /> },
  { layout: 'multiple', label: 'Multiple choice', hint: 'Each voter picks several options, for example 1 to 2 of 4.', icon: <LuSquareCheck /> },
  { layout: 'ranked', label: 'Ranking', hint: 'Each voter puts all the options in order. Scored by points.', icon: <LuListOrdered /> },
  { layout: 'yesno', label: 'Yes/no list', hint: 'Each voter approves, or not, each statement of a list.', icon: <LuListChecks /> },
]

const NumberSelect = ({ value, from, to, label, testId, onChange }: { value: number; from: number; to: number; label: string; testId: string; onChange: (n: number) => void }) => (
  <chakra.select
    aria-label={label}
    data-testid={testId}
    value={value}
    onChange={(e) => onChange(Number(e.target.value))}
    mx={1.5}
    px={2}
    h='32px'
    w='64px'
    borderRadius='xs'
    border='1px solid'
    borderColor='border.emphasized'
    bg='bg.panel'
    fontFamily='mono'
    fontSize='sm'
  >
    {Array.from({ length: to - from + 1 }, (_, i) => from + i).map((n) => (
      <option key={n} value={n}>
        {n}
      </option>
    ))}
  </chakra.select>
)

const Note = ({ children, testId }: { children: ReactNode; testId: string }) => (
  <Text fontSize='sm' color='fg.muted' mt={5} pt={4} borderTop='1px solid' borderColor='border.muted' data-testid={testId}>
    {children}
  </Text>
)

interface Props<T extends BallotDraft> {
  draft: T
  onChange: (draft: T) => void
}

/** The ballot of a vote: how voters answer, the options or statements and the layout's rules. */
export const BallotEditor = <T extends BallotDraft>({ draft: d, onChange }: Props<T>) => {
  const set = (change: Partial<BallotDraft>) => onChange({ ...d, ...change })
  const setOption = (i: number, change: Partial<BallotDraft['options'][number]>) =>
    set({ options: d.options.map((o, n) => (n === i ? { ...o, ...change } : o)) })
  const limits = clampLimits(d)
  const n = d.options.length
  const most = maxOptions(d.layout)
  const item = itemWord(d.layout)
  const Item = item === 'option' ? 'Option' : 'Statement'

  return (
    <Box as='section' aria-label='Ballot' bg='bg.panel' border='1px solid' borderColor='border' borderRadius='lg' p={{ base: 4, md: 6 }} data-testid='ballot-editor' data-layout={d.layout}>
      <Text fontSize='sm' fontWeight='medium' mb={2} id='ballot-layout'>
        How do voters answer?
      </Text>
      <SimpleGrid columns={{ base: 1, sm: 2 }} gap={2} role='radiogroup' aria-labelledby='ballot-layout'>
        {LAYOUTS.map((l) => {
          const checked = d.layout === l.layout
          return (
            <chakra.button
              key={l.layout}
              type='button'
              role='radio'
              aria-checked={checked}
              data-testid={`layout-${l.layout}`}
              onClick={() => set({ layout: l.layout })}
              textAlign='left'
              p={3}
              borderRadius='md'
              border='1px solid'
              borderColor={checked ? 'primary' : 'border.emphasized'}
              boxShadow={checked ? '0 0 0 1px var(--chakra-colors-primary)' : undefined}
              bg={checked ? 'primary/8' : 'transparent'}
              cursor='pointer'
              _focusVisible={{ outline: '2px solid', outlineColor: 'primary', outlineOffset: '2px' }}
            >
              <Flex align='center' gap={2} fontWeight={checked ? 'bold' : 'medium'} fontSize='sm'>
                <Box color={checked ? 'primary' : 'fg.muted'} fontSize='16px' aria-hidden>
                  {l.icon}
                </Box>
                {l.label}
              </Flex>
              <Text fontSize='xs' color='fg.muted' mt={1}>
                {l.hint}
              </Text>
            </chakra.button>
          )
        })}
      </SimpleGrid>
      <Text fontSize='xs' color='fg.muted' mt={2} data-testid='one-question-hint'>
        A vote asks one question, its title. To ask several, create one vote for each.
      </Text>

      {d.layout === 'multiple' && (
        // Above the options, so that adding or removing one never moves these controls.
        <Box mt={4} p={3} borderRadius='md' bg='bg.subtle' data-testid='limits'>
          <Text fontSize='sm' fontWeight='medium' mb={1.5}>
            How many options can a voter choose?
          </Text>
          <Text fontSize='sm' lineHeight='40px'>
            Voters choose at least
            <NumberSelect label='Fewest options' testId='limit-min' value={limits.min} from={0} to={n} onChange={(v) => onChange(setLimit(d, 'min', v))} />
            and at most
            <NumberSelect label='Most options' testId='limit-max' value={limits.max} from={1} to={n} onChange={(v) => onChange(setLimit(d, 'max', v))} />
            of the{' '}
            <Text as='span' fontFamily='mono'>
              {n}
            </Text>{' '}
            options.
          </Text>
          {limits.min === 0 && (
            <Text fontSize='sm' mb={1.5} data-testid='select-none-note'>
              With at least 0, a voter may select none. The result cannot show how many did.
            </Text>
          )}
          <Text fontSize='xs' color='fg.muted' data-testid='limits-note'>
            These two numbers stay as you set them when you add options. Check them before you create the vote.
          </Text>
        </Box>
      )}

      <Text fontSize='sm' fontWeight='medium' mt={5} mb={2}>
        {d.layout === 'yesno' ? 'Statements' : 'Options'}
      </Text>
      <Stack gap={2.5}>
        {d.options.map((o, i) => (
          <Flex key={i} gap={2} align='flex-start' data-testid='option-editor'>
            <Flex align='center' justify='center' boxSize='40px' flexShrink={0} fontFamily='mono' fontSize='sm' color='fg.subtle' aria-hidden>
              {i + 1}
            </Flex>
            <Stack gap={1.5} flex='1' minW={0}>
              <Input
                placeholder={d.layout === 'yesno' ? `Statement ${i + 1}, for example: Approve the budget` : `Option ${i + 1}`}
                aria-label={`${Item} ${i + 1}`}
                value={o.title}
                maxLength={120}
                onChange={(e) => setOption(i, { title: e.target.value })}
              />
              <Input
                size='sm'
                variant='flushed'
                placeholder='Description (optional)'
                aria-label={`${Item} ${i + 1} description`}
                value={o.description}
                maxLength={1000}
                onChange={(e) => setOption(i, { description: e.target.value })}
              />
            </Stack>
            <IconButton
              variant='ghost'
              size='sm'
              mt='4px'
              aria-label={`Remove ${item} ${i + 1}`}
              disabled={n <= MIN_OPTIONS}
              title={n <= MIN_OPTIONS ? `A ballot needs at least ${MIN_OPTIONS} ${item}s` : undefined}
              onClick={() => onChange(removeOption(d, i))}
            >
              <LuX />
            </IconButton>
          </Flex>
        ))}
      </Stack>
      <Flex align='center' gap={3} mt={3} ps='48px' wrap='wrap'>
        <Button size='sm' variant='outline' disabled={n >= most} onClick={() => onChange(addOption(d))} data-testid='add-option'>
          <LuPlus /> Add {item === 'option' ? 'an option' : 'a statement'}
        </Button>
        {n >= most && (
          <Text fontSize='xs' color={n > most ? 'red.fg' : 'fg.muted'} data-testid='options-limit'>
            {d.layout === 'yesno' ? `A list has at most ${most} statements.` : `A question has at most ${most} options.`}
            {n > most ? ` Remove ${n - most}.` : ''}
          </Text>
        )}
      </Flex>

      {d.layout === 'single' && (
        <Stack gap={3} mt={5} pt={4} borderTop='1px solid' borderColor='border.muted'>
          <Switch.Root checked={d.blank} onCheckedChange={(e) => set({ blank: e.checked })} size='sm'>
            <Switch.HiddenInput aria-label='Allow a blank vote' />
            <Switch.Control />
            <Switch.Label fontWeight='normal'>Add a “Blank vote” option, so voters can take part without choosing</Switch.Label>
          </Switch.Root>
          <Text fontSize='xs' color='fg.muted' mt={-1.5} data-testid='blank-note'>
            A blank vote counts as taking part. The result shows how many there were on a line of its own, and it never wins.
          </Text>
        </Stack>
      )}
      {d.layout === 'multiple' && limits.min > 0 && (
        <Note testId='multiple-note'>
          There is no blank vote here. Set “at least” to 0 to let voters send a ballot that selects none.
        </Note>
      )}
      {d.layout === 'ranked' && (
        <Note testId='ranked-note'>
          A ranking is scored by points (a Borda count), not by a runoff. Each ballot gives its first choice{' '}
          <Text as='span' fontFamily='mono'>{n - 1}</Text> {n - 1 === 1 ? 'point' : 'points'}, one less for each place down, and none
          for the last. The result shows the points of each option; the option with the most comes first.
        </Note>
      )}
      {d.layout === 'yesno' && (
        <Note testId='yesno-note'>
          Each voter ticks the statements they approve, each on its own, and may tick none. The result shows, for each statement,
          how many approved it and how many did not: a ballot cannot tell a “no” from a statement left blank.
        </Note>
      )}
    </Box>
  )
}
