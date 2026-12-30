import { fireEvent, screen } from '@testing-library/react'
import type { LayoutKind } from '@vocdoni/wardens-sdk'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import type { Answer, BallotView } from '~lib/answers'
import { renderUi } from '~test/render'
import { QuestionCard } from './QuestionCard'

const ballot = (kind: LayoutKind, extra: Partial<BallotView> = {}): BallotView => ({
  kind,
  options: [
    { title: 'Alpha', description: '<b>bold</b> [a link](https://example.org)' },
    { title: 'Beta', description: '' },
    { title: 'Gamma', description: '' },
  ],
  blank: false,
  min: kind === 'ranked' ? 3 : kind === 'yesno' ? 0 : 1,
  max: kind === 'single' ? 1 : 3,
  ...extra,
})

const Harness = ({ b }: { b: BallotView }) => {
  const [answer, setAnswer] = useState<Answer>([])
  return (
    <>
      <QuestionCard title='Pick' ballot={b} answer={answer} onChange={setAnswer} />
      <output data-testid='answer'>{JSON.stringify(answer)}</output>
    </>
  )
}

const answer = () => screen.getByTestId('answer').textContent

describe('QuestionCard', () => {
  it('shows descriptions as plain text: markup is never interpreted', () => {
    const { container } = renderUi(<Harness b={ballot('single')} />)
    expect(screen.getByText('<b>bold</b> [a link](https://example.org)')).toBeTruthy()
    expect(container.querySelector('b')).toBeNull()
    expect(container.querySelector('a')).toBeNull()
  })

  it('names the group of options after the vote’s title, which is the question', () => {
    renderUi(<Harness b={ballot('single')} />)
    expect(screen.getByRole('radiogroup', { name: 'Pick' })).toBeTruthy()
  })

  it('single choice: radios, one at a time', () => {
    renderUi(<Harness b={ballot('single', { blank: true })} />)
    fireEvent.click(screen.getByRole('radio', { name: /Alpha/ }))
    fireEvent.click(screen.getByRole('radio', { name: /Blank vote/ }))
    expect(answer()).toBe('[3]')
    expect(screen.getByTestId('question-status').textContent).toContain('Ready')
  })

  it('multiple choice: checkboxes with the rule in words, locked at the maximum, and no blank vote', () => {
    renderUi(<Harness b={ballot('multiple', { min: 1, max: 2 })} />)
    expect(screen.getByTestId('question-rule').textContent).toBe('Choose from 1 to 2 options.')
    expect(screen.queryByRole('checkbox', { name: /Blank vote/ })).toBeNull()
    fireEvent.click(screen.getByRole('checkbox', { name: /Alpha/ }))
    fireEvent.click(screen.getByRole('checkbox', { name: /Gamma/ }))
    expect(answer()).toBe('[0,2]')
    expect((screen.getByRole('checkbox', { name: /Beta/ }) as HTMLInputElement).disabled).toBe(true)
  })

  it('multiple choice from 0: says that an empty ballot selects none and can be sent', () => {
    renderUi(<Harness b={ballot('multiple', { min: 0, max: 2 })} />)
    expect(screen.getByTestId('question-rule').textContent).toBe('Choose up to 2 options, or none.')
    expect(screen.getByTestId('question').hasAttribute('data-valid')).toBe(true)
    expect(screen.getByTestId('question-status').textContent).toMatch(/selects no option\. You can send it like this/)
    fireEvent.click(screen.getByRole('checkbox', { name: /Beta/ }))
    expect(screen.getByTestId('question-status').textContent).toContain('Ready')
  })

  it('ranking: a tap gives the next position, a second tap takes it back', () => {
    renderUi(<Harness b={ballot('ranked')} />)
    const badges = () => screen.getAllByTestId('rank-badge').map((badge) => badge.textContent)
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

  it('yes/no list: a checkbox per statement, any of them or none', () => {
    renderUi(<Harness b={ballot('yesno')} />)
    expect(screen.getByTestId('question-rule').textContent).toBe('Tick each statement you approve. You may tick none.')
    expect(screen.getByTestId('question-status').textContent).toMatch(/approves no statement/)
    for (const name of [/Gamma/, /Alpha/, /Beta/]) fireEvent.click(screen.getByRole('checkbox', { name }))
    expect(answer()).toBe('[0,1,2]')
    fireEvent.click(screen.getByRole('checkbox', { name: /Beta/ }))
    expect(answer()).toBe('[0,2]')
    expect(screen.getAllByRole('checkbox').every((box) => !(box as HTMLInputElement).disabled)).toBe(true)
  })
})
