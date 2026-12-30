import { Box, Button, Flex, Stack, Text } from '@chakra-ui/react'
import { LuCheck, LuRotateCcw } from 'react-icons/lu'
import { answerProblem, blankIndex, emptyText, fullText, optionLocked, ruleText, tapOption, type Answer, type BallotView } from '~lib/answers'
import { ChoiceCard, RankCard } from './OptionCard'

interface Props {
  /** The vote's title, which is the question: it names the group of options. */
  title: string
  ballot: BallotView
  answer: Answer
  disabled?: boolean
  onChange: (answer: Answer) => void
}

/** The ballot's one question: its rule in words, its options or statements as cards and what is left to do. */
export const QuestionCard = ({ title, ballot: b, answer, disabled, onChange }: Props) => {
  const problem = answerProblem(b, answer)
  const tap = (i: number) => onChange(tapOption(b, answer, i))
  const note = fullText(b, answer)
  const empty = emptyText(b, answer)
  return (
    <Box as='section' aria-label='Your ballot' data-testid='question' data-layout={b.kind} data-valid={problem ? undefined : ''}>
      <Flex justify='space-between' align='center' gap={3} mb={3} minH='28px'>
        <Text fontSize='sm' color='fg.muted' data-testid='question-rule'>
          {ruleText(b)}
        </Text>
        {b.kind === 'ranked' && answer.length > 0 && !disabled && (
          <Button size='xs' variant='ghost' onClick={() => onChange([])} flexShrink={0}>
            <LuRotateCcw /> Start over
          </Button>
        )}
      </Flex>

      <Stack gap={2.5} role={b.kind === 'single' ? 'radiogroup' : 'group'} aria-label={title}>
        {b.options.map((option, i) =>
          b.kind === 'ranked' ? (
            <RankCard
              key={i}
              title={option.title}
              description={option.description}
              rank={answer.includes(i) ? answer.indexOf(i) + 1 : undefined}
              next={answer.length + 1}
              disabled={disabled}
              onTap={() => tap(i)}
            />
          ) : (
            <ChoiceCard
              key={i}
              type={b.kind === 'single' ? 'radio' : 'checkbox'}
              name='ballot'
              title={option.title}
              description={option.description}
              checked={answer.includes(i)}
              locked={optionLocked(b, answer, i)}
              disabled={disabled}
              onChange={() => tap(i)}
            />
          )
        )}
        {b.blank && (
          <ChoiceCard
            type='radio'
            name='ballot'
            title='Blank vote'
            description='Take part without choosing any option.'
            checked={answer.includes(blankIndex(b))}
            quiet
            disabled={disabled}
            onChange={() => tap(blankIndex(b))}
          />
        )}
      </Stack>

      <Flex align='center' gap={1.5} mt={2.5} fontSize='sm' color={problem || empty ? 'fg.muted' : 'primary'} role='status' data-testid='question-status'>
        {problem ? (
          answer.length > 0 && problem
        ) : empty ? (
          empty
        ) : (
          <>
            <LuCheck aria-hidden /> Ready{note ? `. ${note}` : ''}
          </>
        )}
      </Flex>
    </Box>
  )
}
