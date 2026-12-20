import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { renderUi } from '../../test/render'
import { GLOSSARY, glossaryTerms, type GlossaryId } from './glossary'
import { GlossaryList, Term } from './Term'

const REQUIRED: GlossaryId[] = [
  'warden',
  'hub',
  'committee',
  'threshold',
  'quorum',
  'batch',
  'log-head',
  'receipt',
  'revote',
  'excluded',
  'quarantined',
  'complaint',
  'csp',
  'census',
  'open-mode',
  'ballot-proof',
  'stock',
  'verified',
  'trusted-wardens',
  'self-consistency',
  'counted-set',
  'partial-sum',
  'key-ceremony',
  'tally',
  'params-digest',
  'ballot-rules',
]

describe('glossary', () => {
  it('defines every term in one or two short sentences, without em dashes', () => {
    expect(Object.keys(GLOSSARY).sort()).toEqual([...REQUIRED].sort())
    for (const { id, term, definition } of glossaryTerms) {
      expect(term.length, id).toBeGreaterThan(0)
      expect(definition, id).not.toMatch(/[—–]/)
      expect(definition.length, id).toBeLessThanOrEqual(190)
      expect(definition.split(/[.!?](?:\s|$)/).filter(Boolean).length, id).toBeLessThanOrEqual(2)
    }
  })
  it('lists the terms in alphabetical order', () => {
    renderUi(<GlossaryList />)
    const shown = [...screen.getByTestId('glossary-list').querySelectorAll('dt')].map((dt) => dt.textContent)
    expect(shown).toEqual(glossaryTerms.map((t) => t.term))
    expect(shown).toHaveLength(REQUIRED.length)
    expect(document.getElementById('glossary-warden')).toBeTruthy()
  })
})

describe('Term', () => {
  it('is a marked button that opens its definition and closes on Escape', async () => {
    renderUi(
      <p>
        Each <Term id='warden'>warden</Term> holds a share.
      </p>
    )
    const term = screen.getByRole('button', { name: 'warden' })
    expect(term.getAttribute('data-glossary')).toBe('warden')
    expect(term.getAttribute('aria-expanded')).toBe('false')
    expect(screen.queryByTestId('glossary-popover')).toBeNull()

    fireEvent.click(term)
    const popover = await screen.findByTestId('glossary-popover')
    expect(popover.textContent).toContain(GLOSSARY.warden.definition)
    expect(term.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByRole('dialog', { name: 'Warden' })).toBeTruthy()

    fireEvent.keyDown(popover, { key: 'Escape' })
    await waitFor(() => expect(term.getAttribute('aria-expanded')).toBe('false'))
  })
  it('shows the term itself when given no children', () => {
    renderUi(<Term id='threshold' />)
    expect(screen.getByRole('button', { name: 'Threshold (θ)' })).toBeTruthy()
  })
})
