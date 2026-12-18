import { fireEvent, screen } from '@testing-library/react'
import type { MetadataQuestion } from '@vocdoni/wardens-sdk'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import type { Answer } from '~lib/answers'
import { renderUi } from '~test/render'
import { QuestionCard } from './QuestionCard'

const question = (type: MetadataQuestion['type'], extra: Partial<MetadataQuestion> = {}): MetadataQuestion => ({
  title: 'Pick',
  description: 'Line one\nLine two',
  type,
  options: [
    { title: 'Alpha', description: '<b>bold</b> [a link](https://example.org)' },
    { title: 'Beta', description: '' },
    { title: 'Gamma', description: '' },
  ],
  ...extra,
})

const Harness = ({ q }: { q: MetadataQuestion }) => {
  const [answer, setAnswer] = useState<Answer>([])
  return (
    <>
      <QuestionCard index={0} total={1} question={q} answer={answer} onChange={setAnswer} />
      <output data-testid='answer'>{JSON.stringify(answer)}</output>
    </>
  )
}

const answer = () => screen.getByTestId('answer').textContent

describe('QuestionCard', () => {
  it('shows descriptions as plain text: markup is never interpreted', () => {
    const { container } = renderUi(<Harness q={question('single')} />)
    expect(screen.getByText('<b>bold</b> [a link](https://example.org)')).toBeTruthy()
    expect(container.querySelector('b')).toBeNull()
    expect(container.querySelector('a')).toBeNull()
  })

  it('single choice: radios, one at a time', () => {
    renderUi(<Harness q={question('single', { blank: true })} />)
    fireEvent.click(screen.getByRole('radio', { name: /Alpha/ }))
    fireEvent.click(screen.getByRole('radio', { name: /Blank vote/ }))
    expect(answer()).toBe('[3]')
    expect(screen.getByTestId('question-status').textContent).toContain('Ready')
  })

  it('multiple choice: checkboxes with the rule in words, locked at the maximum', () => {
    renderUi(<Harness q={question('multiple', { min: 1, max: 2 })} />)
    expect(screen.getByTestId('question-rule').textContent).toBe('Choose from 1 to 2 options.')
    fireEvent.click(screen.getByRole('checkbox', { name: /Alpha/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /Gamma/ }))
    expect(answer()).toBe('[0,2]')
    expect((screen.getByRole('checkbox', { name: /Beta/ }) as HTMLInputElement).disabled).toBe(true)
  })

  it('ranking: a tap gives the next position, a second tap takes it back', () => {
    renderUi(<Harness q={question('ranked')} />)
    const badges = () => screen.getAllByTestId('rank-badge').map((b) => b.textContent)
    expect(badges()).toEqual(['', '', ''])
    fireEvent.click(screen.getByRole('button', { name: /^Gamma\b.*Not ranked/ }))
    fireEvent.click(screen.getByRole('button', { name: /^Alpha\b.*Not ranked/ }))
    expect(answer()).toBe('[2,0]')
    expect(badges()).toEqual(['2', '', '1'])
    expect(screen.getByTestId('question-status').textContent).toBe('Rank 1 more option.')
    fireEvent.click(screen.getByRole('button', { name: /^Gamma\b.*Position 1/ }))
    expect(answer()).toBe('[0]')
    expect(screen.getByRole('button', { name: /^Alpha\b.*Position 1/ })).toBeTruthy()
  })
})
