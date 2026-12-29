import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { renderUi } from '~test/render'
import { refusalText } from '~sdk/vote'
import { loadLastVote, saveLastVote } from '~store/voter'
import { CodeCard, CODE_NOTE, QUEUED_NOTE, REPLACED_NOTE, STORED_NOTE } from './CodeCard'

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

  it('shows the code at once, says it is not stored yet, then stored or refused in plain words', () => {
    const href = 'http://explorer.example.org/verify#CODE'
    const queued = renderUi(<CodeCard code='CODE' href={href} state='queued' />)
    expect(screen.getByTestId('verification-code').textContent).toBe('CODE')
    expect(screen.getByTestId('code-state').textContent).toBe(QUEUED_NOTE)
    queued.unmount()
    const stored = renderUi(<CodeCard code='CODE' href={href} state='stored' />)
    expect(screen.getByTestId('code-state').textContent).toBe(STORED_NOTE)
    stored.unmount()
    renderUi(<CodeCard code='CODE' href={href} state='refused' refusal={refusalText('ElectionClosed')} />)
    expect(screen.getByTestId('code-state').textContent).toBe(
      'Not stored: the vote closed before the wardens could store it. You can vote again.'
    )
    expect(refusalText('SomethingNew')).toBe('the service refused it')
  })

  it('keeps a queued ballot and its digest across reloads', () => {
    const hub = 'http://hub.example.org'
    const vote = { code: 'CODE', at: 1, pkgDigest: 'ab'.repeat(32), state: 'queued' as const }
    saveLastVote(window.localStorage, hub, 'e1', 'v1', vote)
    expect(loadLastVote(window.localStorage, hub, 'e1', 'v1')).toEqual(vote)
    saveLastVote(window.localStorage, hub, 'e1', 'v1', { ...vote, state: 'refused', reason: 'CustodyRefused' })
    expect(loadLastVote(window.localStorage, hub, 'e1', 'v1')).toMatchObject({ state: 'refused', reason: 'CustodyRefused' })
  })
})
