import { Box, Button, chakra, Flex, IconButton, Input, SimpleGrid, Stack, Switch, Text, Textarea } from '@chakra-ui/react'
import type { QuestionType } from '@vocdoni/wardens-sdk'
import type { ReactNode } from 'react'
import { LuCircleDot, LuListOrdered, LuPlus, LuSquareCheck, LuTrash2, LuX } from 'react-icons/lu'
import { clampLimits, MAX_OPTIONS, MIN_OPTIONS, newOption, type QuestionDraft } from '~pages/draft'

const TYPES: { type: QuestionType; label: string; hint: string; icon: ReactNode }[] = [
  { type: 'single', label: 'Single choice', hint: 'Each voter picks one option.', icon: <LuCircleDot /> },
  { type: 'multiple', label: 'Multiple choice', hint: 'Each voter picks several options.', icon: <LuSquareCheck /> },
  { type: 'ranked', label: 'Ranking', hint: 'Each voter puts all the options in order.', icon: <LuListOrdered /> },
]

const NumberSelect = ({ value, from, to, label, onChange }: { value: number; from: number; to: number; label: string; onChange: (n: number) => void }) => (
  <chakra.select
    aria-label={label}
    value={value}
    onChange={(e) => onChange(Number(e.target.value))}
    mx={1.5}
    px={2}
    h='32px'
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

interface Props {
  index: number
  total: number
  question: QuestionDraft
  onChange: (question: QuestionDraft) => void
  onRemove?: () => void
}

/** One question of the editor: its text, its type, its options with descriptions and its rules. */
export const QuestionEditor = ({ index, total, question: q, onChange, onRemove }: Props) => {
  const set = (change: Partial<QuestionDraft>) => onChange({ ...q, ...change })
  const setOption = (i: number, change: Partial<QuestionDraft['options'][number]>) =>
    set({ options: q.options.map((o, n) => (n === i ? { ...o, ...change } : o)) })
  const limits = clampLimits(q)
  const id = `question-${index}`

  return (
    <Box as='section' aria-label={`Question ${index + 1}`} bg='bg.panel' border='1px solid' borderColor='border' borderRadius='lg' p={{ base: 4, md: 6 }} data-testid='question-editor'>
      <Flex justify='space-between' align='center' mb={3}>
        <Text fontSize='xs' color='fg.subtle' textTransform='uppercase' letterSpacing='wide'>
          Question <Text as='span' fontFamily='mono'>{index + 1}</Text>
          {total > 1 && (
            <>
              {' '}
              of <Text as='span' fontFamily='mono'>{total}</Text>
            </>
          )}
        </Text>
        {onRemove && (
          <Button size='xs' variant='ghost' onClick={onRemove} aria-label={`Remove question ${index + 1}`}>
            <LuTrash2 /> Remove
          </Button>
        )}
      </Flex>

      <Stack gap={3}>
        <Input
          id={`${id}-title`}
          size='lg'
          fontWeight='medium'
          placeholder='What do you want to ask?'
          aria-label={`Question ${index + 1} title`}
          value={q.title}
          maxLength={200}
          onChange={(e) => set({ title: e.target.value })}
        />
        <Textarea
          placeholder='Add context for voters (optional)'
          aria-label={`Question ${index + 1} description`}
          value={q.description}
          rows={2}
          maxLength={2000}
          onChange={(e) => set({ description: e.target.value })}
        />
      </Stack>

      <Text fontSize='sm' fontWeight='medium' mt={5} mb={2} id={`${id}-type`}>
        How do voters answer?
      </Text>
      <SimpleGrid columns={{ base: 1, sm: 3 }} gap={2} role='radiogroup' aria-labelledby={`${id}-type`}>
        {TYPES.map((t) => {
          const checked = q.type === t.type
          return (
            <chakra.button
              key={t.type}
              type='button'
              role='radio'
              aria-checked={checked}
              data-testid={`type-${t.type}`}
              onClick={() => set({ type: t.type })}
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
                  {t.icon}
                </Box>
                {t.label}
              </Flex>
              <Text fontSize='xs' color='fg.muted' mt={1}>
                {t.hint}
              </Text>
            </chakra.button>
          )
        })}
      </SimpleGrid>

      <Text fontSize='sm' fontWeight='medium' mt={5} mb={2}>
        Options
      </Text>
      <Stack gap={2.5}>
        {q.options.map((o, i) => (
          <Flex key={i} gap={2} align='flex-start' data-testid='option-editor'>
            <Flex align='center' justify='center' boxSize='40px' flexShrink={0} fontFamily='mono' fontSize='sm' color='fg.subtle' aria-hidden>
              {i + 1}
            </Flex>
            <Stack gap={1.5} flex='1' minW={0}>
              <Input
                placeholder={`Option ${i + 1}`}
                aria-label={`Question ${index + 1}, option ${i + 1}`}
                value={o.title}
                maxLength={120}
                onChange={(e) => setOption(i, { title: e.target.value })}
              />
              <Input
                size='sm'
                variant='flushed'
                placeholder='Description (optional)'
                aria-label={`Question ${index + 1}, option ${i + 1} description`}
                value={o.description}
                maxLength={1000}
                onChange={(e) => setOption(i, { description: e.target.value })}
              />
            </Stack>
            <IconButton
              variant='ghost'
              size='sm'
              mt='4px'
              aria-label={`Remove option ${i + 1} of question ${index + 1}`}
              disabled={q.options.length <= MIN_OPTIONS}
              title={q.options.length <= MIN_OPTIONS ? 'A question needs at least 2 options' : undefined}
              onClick={() => set({ options: q.options.filter((_, n) => n !== i) })}
            >
              <LuX />
            </IconButton>
          </Flex>
        ))}
      </Stack>
      <Flex align='center' gap={3} mt={3} ps='48px' wrap='wrap'>
        <Button
          size='sm'
          variant='outline'
          disabled={q.options.length >= MAX_OPTIONS}
          onClick={() => set({ options: [...q.options, newOption()], max: q.max >= q.options.length ? q.options.length + 1 : q.max })}
          data-testid='add-option'
        >
          <LuPlus /> Add an option
        </Button>
        {q.options.length >= MAX_OPTIONS && (
          <Text fontSize='xs' color='fg.muted'>
            A question has at most {MAX_OPTIONS} options.
          </Text>
        )}
      </Flex>

      {q.type !== 'ranked' && (
        <Stack gap={3} mt={5} pt={4} borderTop='1px solid' borderColor='border.muted'>
          {q.type === 'multiple' && (
            <Text fontSize='sm' data-testid='limits'>
              Voters choose at least
              <NumberSelect label='Fewest options' value={limits.min} from={1} to={limits.max} onChange={(min) => set({ min })} />
              and at most
              <NumberSelect
                label='Most options'
                value={limits.max}
                from={1}
                to={q.options.length}
                onChange={(max) => set({ max, min: Math.min(q.min, max) })}
              />
              options.
            </Text>
          )}
          <Switch.Root checked={q.blank} onCheckedChange={(e) => set({ blank: e.checked })} size='sm'>
            <Switch.HiddenInput aria-label={`Question ${index + 1}: allow a blank vote`} />
            <Switch.Control />
            <Switch.Label fontWeight='normal'>Add a “Blank vote” option, so voters can take part without choosing</Switch.Label>
          </Switch.Root>
        </Stack>
      )}
      {q.type === 'ranked' && (
        <Text fontSize='sm' color='fg.muted' mt={5} pt={4} borderTop='1px solid' borderColor='border.muted'>
          Voters put every option in order, and the option that voters place highest overall wins. Behind this, each ballot
          gives its first choice <Text as='span' fontFamily='mono'>{q.options.length - 1}</Text>{' '}
          {q.options.length - 1 === 1 ? 'point' : 'points'}, one less for each place down, and none for the last; the result
          shows the points of each option.
        </Text>
      )}
    </Box>
  )
}
