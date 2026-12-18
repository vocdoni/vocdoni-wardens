import { fireEvent, screen } from '@testing-library/react'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { newQuestion, type QuestionDraft } from '~pages/draft'
import { renderUi } from '~test/render'
import { QuestionEditor } from './QuestionEditor'

const Harness = ({ start }: { start: Partial<QuestionDraft> }) => {
  const [q, setQ] = useState<QuestionDraft>({ ...newQuestion(), ...start })
  return (
    <>
      <QuestionEditor index={0} total={1} question={q} onChange={setQ} />
      <output data-testid='draft'>{JSON.stringify({ min: q.min, max: q.max, n: q.options.length })}</output>
    </>
  )
}

const value = (testId: string) => (screen.getByTestId(testId) as HTMLSelectElement).value
const draft = () => screen.getByTestId('draft').textContent

describe('QuestionEditor limits', () => {
  it('shows no limits for a single choice question', () => {
    renderUi(<Harness start={{}} />)
    expect(screen.queryByTestId('limits')).toBeNull()
  })

  it('says the limits in one sentence, before the options', () => {
    renderUi(<Harness start={{ type: 'multiple' }} />)
    const limits = screen.getByTestId('limits')
    expect(limits.textContent).toContain('Voters choose at least12and at most12of the 2 options.')
    const firstOption = screen.getAllByTestId('option-editor')[0]
    expect(limits.compareDocumentPosition(firstOption) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('keeps the limits when options are added: "1 to 2 of 4"', () => {
    renderUi(<Harness start={{ type: 'multiple' }} />)
    fireEvent.click(screen.getByTestId('add-option'))
    fireEvent.click(screen.getByTestId('add-option'))
    expect(draft()).toBe('{"min":1,"max":2,"n":4}')
    expect(value('limit-min')).toBe('1')
    expect(value('limit-max')).toBe('2')
    expect(screen.getByTestId('limits').textContent).toContain('of the 4 options.')
  })

  it('pulls the limits back when an option is removed, and does not raise them again', () => {
    renderUi(<Harness start={{ type: 'multiple', min: 3, max: 3, options: [1, 2, 3].map(() => ({ title: '', description: '' })) }} />)
    fireEvent.click(screen.getByRole('button', { name: 'Remove option 3 of question 1' }))
    expect(draft()).toBe('{"min":2,"max":2,"n":2}')
    fireEvent.click(screen.getByTestId('add-option'))
    expect(draft()).toBe('{"min":2,"max":2,"n":3}')
  })

  it('moves the other limit when the two would cross', () => {
    renderUi(<Harness start={{ type: 'multiple', min: 1, max: 2, options: [1, 2, 3, 4].map(() => ({ title: '', description: '' })) }} />)
    fireEvent.change(screen.getByTestId('limit-min'), { target: { value: '3' } })
    expect(draft()).toBe('{"min":3,"max":3,"n":4}')
    fireEvent.change(screen.getByTestId('limit-max'), { target: { value: '1' } })
    expect(draft()).toBe('{"min":1,"max":1,"n":4}')
  })

  it('says what a blank vote does', () => {
    renderUi(<Harness start={{}} />)
    expect(screen.getByTestId('blank-note').textContent).toMatch(/counts as taking part/)
  })
})
