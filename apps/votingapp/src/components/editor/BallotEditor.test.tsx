import { fireEvent, screen } from '@testing-library/react'
import { useState } from 'react'
import { describe, expect, it } from 'vitest'
import { initialDraft, type BallotDraft } from '~pages/draft'
import { renderUi } from '~test/render'
import { BallotEditor } from './BallotEditor'

const lines = (n: number) => Array.from({ length: n }, () => ({ title: '', description: '' }))

const Harness = ({ start }: { start: Partial<BallotDraft> }) => {
  const [d, setD] = useState<BallotDraft>({ ...initialDraft(), ...start })
  return (
    <>
      <BallotEditor draft={d} onChange={setD} />
      <output data-testid='draft'>{JSON.stringify({ layout: d.layout, min: d.min, max: d.max, n: d.options.length })}</output>
    </>
  )
}

const value = (testId: string) => (screen.getByTestId(testId) as HTMLSelectElement).value
const draft = () => screen.getByTestId('draft').textContent

describe('BallotEditor layouts', () => {
  it('offers the four layouts and says that a vote asks one question', () => {
    renderUi(<Harness start={{}} />)
    expect(screen.getAllByRole('radio').map((r) => r.textContent?.replace(/(choice|Ranking|list).*/, '$1'))).toEqual([
      'Single choice',
      'Multiple choice',
      'Ranking',
      'Yes/no list',
    ])
    expect(screen.getByTestId('one-question-hint').textContent).toBe('A vote asks one question, its title. To ask several, create one vote for each.')
    expect(screen.queryByTestId('add-question')).toBeNull()
  })

  it('keeps the lines when the layout changes, and calls them statements in a yes/no list', () => {
    renderUi(<Harness start={{}} />)
    fireEvent.change(screen.getByLabelText('Option 1'), { target: { value: 'Approve the budget' } })
    fireEvent.click(screen.getByTestId('layout-yesno'))
    expect(draft()).toContain('"layout":"yesno"')
    expect((screen.getByLabelText('Statement 1') as HTMLInputElement).value).toBe('Approve the budget')
    expect(screen.getByTestId('add-option').textContent).toContain('Add a statement')
    expect(screen.getByTestId('yesno-note').textContent).toMatch(/how many approved it and how many did not: a ballot cannot tell a “no” from a statement left blank/)
  })

  it('takes up to 12 options, and up to 64 statements', () => {
    const first = renderUi(<Harness start={{ options: lines(12) }} />)
    expect((screen.getByTestId('add-option') as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByTestId('options-limit').textContent).toBe('A question has at most 12 options.')
    first.unmount()
    const list = renderUi(<Harness start={{ layout: 'yesno', options: lines(63) }} />)
    fireEvent.click(screen.getByTestId('add-option'))
    expect(draft()).toContain('"n":64')
    expect((screen.getByTestId('add-option') as HTMLButtonElement).disabled).toBe(true)
    list.unmount()
    // A long list turned into a question: nothing is dropped, the editor says how many to remove.
    renderUi(<Harness start={{ layout: 'ranked', options: lines(14) }} />)
    expect(screen.getByTestId('options-limit').textContent).toBe('A question has at most 12 options. Remove 2.')
  })

  it('explains that a ranking is scored by points, not a runoff', () => {
    renderUi(<Harness start={{ layout: 'ranked', options: lines(4) }} />)
    expect(screen.getByTestId('ranked-note').textContent).toMatch(/scored by points \(a Borda count\), not by a runoff\. Each ballot gives its first choice 3 points/)
  })

  it('offers a blank vote for single choice only, and says what it does', () => {
    renderUi(<Harness start={{}} />)
    expect(screen.getByTestId('blank-note').textContent).toMatch(/counts as taking part/)
    for (const layout of ['multiple', 'ranked', 'yesno']) {
      fireEvent.click(screen.getByTestId(`layout-${layout}`))
      expect(screen.queryByTestId('blank-note')).toBeNull()
      expect(screen.queryByLabelText('Allow a blank vote')).toBeNull()
    }
  })
})

describe('BallotEditor limits', () => {
  it('shows no limits for a single choice ballot', () => {
    renderUi(<Harness start={{}} />)
    expect(screen.queryByTestId('limits')).toBeNull()
  })

  it('says the limits in one sentence, before the options', () => {
    renderUi(<Harness start={{ layout: 'multiple' }} />)
    const limits = screen.getByTestId('limits')
    expect(limits.textContent).toContain('Voters choose at least012and at most12of the 2 options.')
    const firstOption = screen.getAllByTestId('option-editor')[0]
    expect(limits.compareDocumentPosition(firstOption) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('lets voters select none with a minimum of 0, and says the result cannot count them', () => {
    renderUi(<Harness start={{ layout: 'multiple' }} />)
    expect(screen.queryByTestId('select-none-note')).toBeNull()
    expect(screen.getByTestId('multiple-note').textContent).toMatch(/There is no blank vote here\. Set “at least” to 0/)
    fireEvent.change(screen.getByTestId('limit-min'), { target: { value: '0' } })
    expect(draft()).toBe('{"layout":"multiple","min":0,"max":2,"n":2}')
    expect(screen.getByTestId('select-none-note').textContent).toBe('With at least 0, a voter may select none. The result cannot show how many did.')
    expect(screen.queryByTestId('multiple-note')).toBeNull()
  })

  it('keeps the limits when options are added: "1 to 2 of 4"', () => {
    renderUi(<Harness start={{ layout: 'multiple' }} />)
    fireEvent.click(screen.getByTestId('add-option'))
    fireEvent.click(screen.getByTestId('add-option'))
    expect(draft()).toBe('{"layout":"multiple","min":1,"max":2,"n":4}')
    expect(value('limit-min')).toBe('1')
    expect(value('limit-max')).toBe('2')
    expect(screen.getByTestId('limits').textContent).toContain('of the 4 options.')
  })

  it('pulls the limits back when an option is removed, and does not raise them again', () => {
    renderUi(<Harness start={{ layout: 'multiple', min: 3, max: 3, options: lines(3) }} />)
    fireEvent.click(screen.getByRole('button', { name: 'Remove option 3' }))
    expect(draft()).toBe('{"layout":"multiple","min":2,"max":2,"n":2}')
    fireEvent.click(screen.getByTestId('add-option'))
    expect(draft()).toBe('{"layout":"multiple","min":2,"max":2,"n":3}')
  })

  it('moves the other limit when the two would cross', () => {
    renderUi(<Harness start={{ layout: 'multiple', min: 1, max: 2, options: lines(4) }} />)
    fireEvent.change(screen.getByTestId('limit-min'), { target: { value: '3' } })
    expect(draft()).toBe('{"layout":"multiple","min":3,"max":3,"n":4}')
    fireEvent.change(screen.getByTestId('limit-max'), { target: { value: '1' } })
    expect(draft()).toBe('{"layout":"multiple","min":1,"max":1,"n":4}')
  })
})
