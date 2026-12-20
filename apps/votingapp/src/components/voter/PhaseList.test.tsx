import { screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { phasesFor } from '~sdk/vote'
import { renderUi } from '~test/render'
import { PhaseList } from './PhaseList'

describe('PhaseList', () => {
  it('shows the robot check as a step, and as done once it has passed', () => {
    renderUi(<PhaseList phases={phasesFor(true)} current='pass' />)
    const steps = screen.getByTestId('phase-list').querySelectorAll('li')
    expect(steps[0].textContent).toBe('Checking that you are not a robot done')
    expect(steps[0].getAttribute('data-state')).toBe('done')
    expect(steps[1].textContent).toBe('Getting your voting pass…')
    expect(steps[1].getAttribute('aria-current')).toBe('step')
  })

  it('names the proof as a step of its own, with a note while it runs', () => {
    renderUi(<PhaseList phases={phasesFor(false)} current='proving' detail={<span data-testid='note'>working</span>} />)
    const steps = [...screen.getByTestId('phase-list').querySelectorAll('li')]
    expect(steps.map((s) => s.getAttribute('data-phase'))).toEqual(['rules', 'proving', 'sending'])
    expect(steps[1].textContent).toMatch(/^Sealing your ballot and proving it follows the rules…/)
    expect(steps[1].contains(screen.getByTestId('note'))).toBe(true)
    expect(steps[0].getAttribute('data-state')).toBe('done')
  })

  it('promises no robot check to a browser that already holds its pass', () => {
    renderUi(<PhaseList phases={phasesFor(false)} current='rules' />)
    expect(screen.getByTestId('phase-list').textContent).not.toMatch(/robot/)
  })
})
