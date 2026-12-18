import { screen } from '@testing-library/react'
import type { ElectionMetadata, QuestionResult as SdkResult } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { questionViews, TOTALS_DO_NOT_ADD_UP } from '~lib/results'
import { renderUi } from '~test/render'
import { QuestionResult } from './ResultsBlock'

const metadata: ElectionMetadata = {
  v: 1,
  salt: '00'.repeat(16),
  title: 'T',
  description: '',
  questions: [{ title: 'Who chairs?', description: '', type: 'single', options: [{ title: 'Ana', description: 'Current chair' }, { title: 'Li', description: '' }] }],
  access: 'links',
}

const view = (values: bigint[], consistent: boolean) => {
  const result: SdkResult = { type: 'single', options: values.map((value) => ({ value, share: null })), blank: false, consistent }
  return questionViews(metadata, [result], { final: true, counted: 4 })[0]
}

describe('QuestionResult', () => {
  it('draws a consistent question as bars with shares and a leader', () => {
    renderUi(<QuestionResult view={view([3n, 1n], true)} index={0} total={1} />)
    expect(screen.getByTestId('result-bars')).toBeTruthy()
    expect(screen.getByText('75%')).toBeTruthy()
    expect(screen.getByText('Most votes')).toBeTruthy()
    expect(screen.queryByText(TOTALS_DO_NOT_ADD_UP)).toBeNull()
  })

  it('shows totals that do not add up as exact digits: no bars, no %, no leader', () => {
    const { container } = renderUi(<QuestionResult view={view([18446744069414584320n, 1n], false)} index={0} total={1} />)
    expect(screen.getByText(TOTALS_DO_NOT_ADD_UP)).toBeTruthy()
    expect(screen.getAllByTestId('raw-value').map((cell) => cell.textContent)).toEqual(['18446744069414584320', '1'])
    expect(screen.queryByTestId('result-bars')).toBeNull()
    expect(screen.queryByText('Most votes')).toBeNull()
    expect(container.textContent).not.toContain('%')
  })
})
