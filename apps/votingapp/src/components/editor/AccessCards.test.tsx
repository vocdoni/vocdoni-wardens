import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { NO_MAIL, OTHER_HUB } from '~config/gate'
import { renderUi } from '~test/render'
import { AccessCards, EMAIL_WARNING, LINKS_WARNING, OPEN_WARNING, PLAIN_WARNING } from './AccessCards'

describe('AccessCards', () => {
  it('says what e-mail mode exposes when the organizer picks it', () => {
    renderUi(
      <AccessCards value='email' offer={{}} onChange={() => undefined}>
        <span />
      </AccessCards>
    )
    expect(screen.getByTestId('access-warning').textContent).toBe(EMAIL_WARNING)
    expect(EMAIL_WARNING).toMatch(/the gate \(in memory\) and the mail provider \(which keeps sent mail\) all see every voter’s key: any of them can cast or replace that voter’s ballot, and none can read a ballot\./)
  })

  it('says open mode is for informal polls only', () => {
    renderUi(
      <AccessCards value='open' offer={{}} onChange={() => undefined}>
        <span />
      </AccessCards>
    )
    expect(screen.getByTestId('access-warning').textContent).toBe(OPEN_WARNING)
    expect(OPEN_WARNING).toMatch(/it identifies nobody\. One person can vote many times from many browsers/)
    expect(OPEN_WARNING).toMatch(/Open mode is for informal polls only\.$/)
  })

  it('says first what each mode means for a small group, with the exact warning behind it', () => {
    for (const [mode, warning] of [['links', LINKS_WARNING], ['email', EMAIL_WARNING], ['open', OPEN_WARNING]] as const) {
      const { container, unmount } = renderUi(
        <AccessCards value={mode} offer={{}} onChange={() => undefined}>
          <span />
        </AccessCards>
      )
      const text = container.textContent ?? ''
      expect(screen.getByTestId('access-plain').textContent).toBe(PLAIN_WARNING[mode])
      expect(PLAIN_WARNING[mode]).toMatch(/^For a group like a choir: /)
      expect(text.indexOf(PLAIN_WARNING[mode])).toBeLessThan(text.indexOf(warning))
      expect(screen.getByTestId('access-warning').closest('details')).toBeTruthy()
      unmount()
    }
    expect(PLAIN_WARNING.email).toMatch(/invitation service/)
    expect(PLAIN_WARNING.email).not.toMatch(/gate|key/)
  })

  it('does not let a refused mode be picked, and says why', () => {
    const onChange = vi.fn()
    renderUi(
      <AccessCards value='links' offer={{ email: NO_MAIL, open: OTHER_HUB }} onChange={onChange}>
        <span />
      </AccessCards>
    )
    const email = screen.getByRole('radio', { name: 'E-mail invitations' }) as HTMLButtonElement
    const open = screen.getByRole('radio', { name: 'Open link' }) as HTMLButtonElement
    expect(email.disabled).toBe(true)
    expect(open.disabled).toBe(true)
    fireEvent.click(email)
    fireEvent.click(open)
    expect(onChange).not.toHaveBeenCalled()
    expect(screen.getAllByTestId('access-refusal').map((e) => e.textContent)).toEqual([`Not available: ${NO_MAIL}`, `Not available: ${OTHER_HUB}`])
  })
})
