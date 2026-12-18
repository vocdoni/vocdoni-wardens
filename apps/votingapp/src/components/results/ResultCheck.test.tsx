import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { ResultCheck as Check } from '~api/useResultCheck'
import { CHECKED, SELF_CHECKED } from '~lib/check'
import { renderUi } from '~test/render'
import { ResultCheck } from './ResultCheck'

const show = (check: Check) => renderUi(<ResultCheck check={check} explorerHref='http://explorer.example.org/elections/ab' />)
const outcome = () => screen.getByTestId('result-check').getAttribute('data-check')
const retry = () => undefined

describe('ResultCheck', () => {
  it('says in plain words that the totals were checked', () => {
    const { container } = show({ status: 'done', outcome: { kind: 'checked' }, retry })
    expect(outcome()).toBe('checked')
    expect(screen.getByText(CHECKED)).toBeTruthy()
    expect(CHECKED).toMatch(/^Checked by your browser: these totals are the sum of the counted ballots$/)
    expect(container.textContent).toMatch(/added it up again/)
  })

  it('never calls a check against the hub itself checked or verified', () => {
    const { container } = show({ status: 'done', outcome: { kind: 'self' }, retry })
    expect(outcome()).toBe('self')
    expect(screen.getByText(SELF_CHECKED)).toBeTruthy()
    expect(SELF_CHECKED).toMatch(/^Consistent with this hub’s own data, not independently checked$/)
    expect(container.textContent).not.toMatch(/verified|Checked by your browser/i)
  })

  it('warns when the check fails or finds other totals', () => {
    const refuted = show({ status: 'done', outcome: { kind: 'refuted', reason: 'bad custody signature' }, retry })
    expect(refuted.container.textContent).toMatch(/do not rely on these totals/)
    expect(refuted.container.textContent).toMatch(/bad custody signature/)
    refuted.unmount()
    const differs = show({ status: 'done', outcome: { kind: 'differs', tally: ['1'] }, retry })
    expect(differs.container.textContent).toMatch(/published other totals than this page computed/)
    expect(differs.container.textContent).not.toContain(CHECKED)
  })

  it('offers a button instead of a large download', () => {
    const run = vi.fn()
    const { container } = show({ status: 'ask', size: 'about 7.3 MB', run })
    expect(container.textContent).toMatch(/not checked yet/)
    expect(container.textContent).toMatch(/about 7\.3 MB/)
    fireEvent.click(screen.getByTestId('run-check'))
    expect(run).toHaveBeenCalledOnce()
  })

  it('says so while it runs, and when it could not finish', () => {
    const running = show({ status: 'running' })
    expect(running.container.textContent).toMatch(/Checking the results/)
    running.unmount()
    const again = vi.fn()
    const failed = show({ status: 'error', message: 'network down', retry: again })
    expect(failed.container.textContent).toMatch(/could not be checked/)
    expect(failed.container.textContent).not.toContain(CHECKED)
    fireEvent.click(screen.getByTestId('check-again'))
    expect(again).toHaveBeenCalledOnce()
  })
})
