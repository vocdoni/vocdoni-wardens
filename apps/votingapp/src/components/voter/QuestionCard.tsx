import { Box, Button, Flex, Heading, Stack, Text } from '@chakra-ui/react'
import type { MetadataQuestion } from '@vocdoni/wardens-sdk'
import { LuCheck, LuRotateCcw } from 'react-icons/lu'
import { answerProblem, blankIndex, fullText, optionLocked, ruleText, tapOption, type Answer } from '~lib/answers'
import { ChoiceCard, RankCard } from './OptionCard'

interface Props {
  /** 0-based position, shown as "Question 2 of 3" when the vote has several. */
  index: number
  total: number
  question: MetadataQuestion
  answer: Answer
  disabled?: boolean
  onChange: (answer: Answer) => void
}

/** One question of the ballot: its text, its rule in words, its options as cards and what is left to do. */
export const QuestionCard = ({ index, total, question: q, answer, disabled, onChange }: Props) => {
  const problem = answerProblem(q, answer)
  const tap = (i: number) => onChange(tapOption(q, answer, i))
  const name = `question-${index}`
  return (
    <Box as='section' aria-labelledby={`${name}-title`} data-testid='question' data-valid={problem ? undefined : ''}>
      {total > 1 && (
        <Text fontSize='xs' color='fg.subtle' textTransform='uppercase' letterSpacing='wide' mb={1}>
          Question <Text as='span' fontFamily='mono'>{index + 1}</Text> of <Text as='span' fontFamily='mono'>{total}</Text>
        </Text>
      )}
      <Heading id={`${name}-title`} as='h2' size='xl' overflowWrap='anywhere'>
        {q.title}
      </Heading>
      {q.description && (
        <Text mt={2} color='fg.muted' whiteSpace='pre-wrap' overflowWrap='anywhere'>
          {q.description}
        </Text>
      )}
      <Flex justify='space-between' align='center' gap={3} mt={3} mb={3} minH='28px'>
        <Text fontSize='sm' color='fg.muted' data-testid='question-rule'>
          {ruleText(q)}
        </Text>
        {q.type === 'ranked' && answer.length > 0 && !disabled && (
          <Button size='xs' variant='ghost' onClick={() => onChange([])} flexShrink={0}>
            <LuRotateCcw /> Start over
          </Button>
        )}
      </Flex>

      <Stack gap={2.5} role={q.type === 'single' ? 'radiogroup' : 'group'} aria-labelledby={`${name}-title`}>
        {q.options.map((option, i) =>
          q.type === 'ranked' ? (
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
              type={q.type === 'single' ? 'radio' : 'checkbox'}
              name={name}
              title={option.title}
              description={option.description}
              checked={answer.includes(i)}
              locked={optionLocked(q, answer, i)}
              disabled={disabled}
              onChange={() => tap(i)}
            />
          )
        )}
        {q.blank && q.type !== 'ranked' && (
          <ChoiceCard
            type={q.type === 'single' ? 'radio' : 'checkbox'}
            name={name}
            title='Blank vote'
            description='Take part without choosing any option.'
            checked={answer.includes(blankIndex(q))}
            quiet
            disabled={disabled}
            onChange={() => tap(blankIndex(q))}
          />
        )}
      </Stack>

      <Flex align='center' gap={1.5} mt={2.5} fontSize='sm' color={problem ? 'fg.muted' : 'primary'} role='status' data-testid='question-status'>
        {problem ? (
          answer.length > 0 && problem
        ) : (
          <>
            <LuCheck aria-hidden /> Ready{fullText(q, answer) ? `. ${fullText(q, answer)}` : ''}
          </>
        )}
      </Flex>
    </Box>
  )
}
