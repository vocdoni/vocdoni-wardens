import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { renderUi } from '~test/render'
import { Detail, Plain, PLAIN, StateBadge } from './Plain'

describe('plain words', () => {
  it('opens the definition, which names the technical word', async () => {
    renderUi(<Plain id='guardians'>independent guardians</Plain>)
    const word = screen.getByRole('button', { name: 'independent guardians' })
    expect(word.getAttribute('data-glossary')).toBe('guardians')
    fireEvent.click(word)
    expect((await screen.findByTestId('glossary-popover')).textContent).toContain(PLAIN.guardians.definition)
    expect(PLAIN.guardians.definition).toMatch(/called wardens/)
    expect(PLAIN['invitation-service'].definition).toMatch(/called the gate/)
    expect(PLAIN.setup.definition).toMatch(/key ceremony/)
    expect(PLAIN.basic.definition).toMatch(/stock election/)
  })

  it('keeps the exact wording in the page behind a disclosure', () => {
    const { container } = renderUi(<Detail testId='exact'>The exact sentence.</Detail>)
    expect(container.querySelector('details')?.hasAttribute('open')).toBe(false)
    expect(screen.getByTestId('exact').textContent).toBe('The exact sentence.')
  })

  it('names the states of a vote without jargon', () => {
    renderUi(<StateBadge state='key_ceremony' />)
    expect(screen.getByTestId('state-badge').textContent).toBe('Getting ready')
  })
})
