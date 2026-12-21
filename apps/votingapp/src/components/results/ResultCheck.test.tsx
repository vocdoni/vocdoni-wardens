import { fireEvent, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { ResultCheck as Check } from '~api/useResultCheck'
import { CHECKED, PROOFS_NOT_CHECKED, SELF_CHECKED } from '~lib/check'
import { renderUi } from '~test/render'
import { ResultCheck } from './ResultCheck'

const show = (check: Check) => renderUi(<ResultCheck check={check} explorerHref='http://explorer.example.org/elections/ab' />)
const outcome = () => screen.getByTestId('result-check').getAttribute('data-check')
const retry = () => undefined

describe('ResultCheck', () => {
  it('says in plain words that the totals were checked', () => {
    const { container } = show({ status: 'done', outcome: { kind: 'checked', proofs: true, warnings: [], counted: 2, paramsDigest: null }, retry })
    expect(outcome()).toBe('checked')
    expect(screen.getByText(CHECKED)).toBeTruthy()
    expect(CHECKED).toMatch(/^Checked by your browser: these totals are the sum of the counted ballots$/)
    expect(container.textContent).toMatch(/added it up again/)
    expect(screen.getByTestId('proofs-line').getAttribute('data-proofs')).toBe('checked')
    expect(screen.getByTestId('proofs-line').textContent).toMatch(/Ballot proofs checked\..*this page checked each one/)
    expect(screen.queryByTestId('check-warnings')).toBeNull()
  })

  it('says plainly that ballot proofs were not checked when the verifier skipped them, with its warnings', () => {
    const warnings = ['ballot proofs not checked']
    const { container } = show({ status: 'done', outcome: { kind: 'checked', proofs: false, warnings, counted: 2, paramsDigest: null }, retry })
    expect(screen.getByTestId('proofs-line').getAttribute('data-proofs')).toBe('not-checked')
    expect(container.textContent).toContain(PROOFS_NOT_CHECKED)
    expect(PROOFS_NOT_CHECKED).toMatch(/^Ballot proofs were not checked by this page\./)
    // The bold line already says it in plain words; the verifier's term stays one click away.
    expect(screen.queryByTestId('check-warning')).toBeNull()
    expect(screen.getByTestId('check-warning-terms').textContent).toBe('ballot proofs not checked')
    expect(container.textContent).not.toMatch(/this page checked each one/)
  })

  it('says in plain words which proofs a proof check left out, and keeps the verifier’s term', () => {
    const warnings = ['proofs checked for the counted set only']
    show({ status: 'done', outcome: { kind: 'checked', proofs: true, warnings, counted: 2, paramsDigest: null }, retry })
    expect(screen.getByTestId('check-warning').textContent).toBe(
      'The proofs of the ballots that count were checked. Ballots that do not count, because the same voter replaced them with a later ballot or because they were excluded, were not checked again, and the voting service may no longer keep their proofs. They add nothing to the totals.'
    )
    expect(screen.getByTestId('check-warning-terms').textContent).toBe('proofs checked for the counted set only')
    expect(screen.getByTestId('check-warnings').textContent).not.toMatch(/The check reported/)
  })

  it('quotes a warning it does not know', () => {
    const warnings = ['ballot proofs not checked', 'a new thing']
    show({ status: 'done', outcome: { kind: 'checked', proofs: false, warnings, counted: 2, paramsDigest: null }, retry })
    expect(screen.getAllByTestId('check-warning').map((n) => n.textContent)).toEqual(['The check also reported: “a new thing”.'])
    expect(screen.getByTestId('check-warning-terms').textContent).toBe('ballot proofs not checked; a new thing')
  })

  it('never calls a check against the hub itself checked or verified', () => {
    const { container } = show({ status: 'done', outcome: { kind: 'self', proofs: true, warnings: [], counted: 2, paramsDigest: null }, retry })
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
    const differs = show({ status: 'done', outcome: { kind: 'differs', tally: ['1'], counted: 2, paramsDigest: null }, retry })
    expect(differs.container.textContent).toMatch(/published other totals than this page computed/)
    expect(differs.container.textContent).not.toContain(CHECKED)
  })

  it('offers to check the ballot proofs too, with their download, when the page skipped them', () => {
    const run = vi.fn()
    const outcome = { kind: 'checked' as const, proofs: false, warnings: ['ballot proofs not checked'], counted: 2, paramsDigest: null }
    const { container } = show({ status: 'done', outcome, retry, proofs: { size: 'about 5.4 MB', run } })
    expect(container.textContent).toMatch(/about 5\.4 MB/)
    fireEvent.click(screen.getByTestId('run-proofs'))
    expect(run).toHaveBeenCalledOnce()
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
