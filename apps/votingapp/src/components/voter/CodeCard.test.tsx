import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { renderUi } from '~test/render'
import { CodeCard, CODE_NOTE, REPLACED_NOTE } from './CodeCard'

describe('CodeCard', () => {
  it('promises a check, not that the ballot was counted', () => {
    renderUi(<CodeCard code='CODE' href='http://explorer.example.org/verify#CODE' />)
    expect(screen.getByTestId('code-note').textContent).toBe(CODE_NOTE)
    expect(CODE_NOTE).toMatch(/your ballot arrived and whether it is the one that counts/)
    expect(CODE_NOTE).not.toMatch(/logged and counted|was counted/)
    expect(screen.queryByTestId('replaced-note')).toBeNull()
  })

  it('after a change of vote, says what the earlier code now shows', () => {
    const { container } = renderUi(<CodeCard code='NEW' href='http://explorer.example.org/verify#NEW' replaced />)
    expect(container.textContent).toMatch(/Your new verification code/)
    expect(screen.getByTestId('replaced-note').textContent).toBe(REPLACED_NOTE)
    expect(REPLACED_NOTE).toMatch(/earlier vote now shows “replaced by a newer vote”.*That is expected/)
  })
})
