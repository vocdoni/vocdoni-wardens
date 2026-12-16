import { ChakraProvider } from '@chakra-ui/react'
import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { ReportView } from '~components/verify/ReportView'
import { system } from '~theme'
import type { VerificationReport } from '~types/api'
import { SELF_CONSISTENCY_LABEL, presentReport } from '~verify/present'

const BIG = '76861433640456465'

const report = (over: Partial<VerificationReport> = {}): VerificationReport => ({
  verdict: 'verified',
  hubUrl: 'http://a.test:8700',
  electionId: 'e1'.repeat(32),
  paramsDigest: 'p1'.repeat(32),
  manifestHead: 'm1'.repeat(32),
  state: 'finished',
  tally: [BIG, '3'],
  consistency: 'consistent',
  excludedCount: 1,
  partials: null,
  checkKind: 'full',
  ballotProofsChecked: false,
  receipt: null,
  trustSource: 'user',
  trustListSha256: 'ab'.repeat(32),
  bytesReceived: 2048,
  error: null,
  ...over,
})

const show = (r: VerificationReport, electionVerified?: boolean, hubTally?: string[] | null) => {
  render(
    <ChakraProvider value={system}>
      <ReportView report={r} context={{ electionVerified }} hubTally={hubTally} />
    </ChakraProvider>
  )
  return screen.getByTestId('verdict-badge')
}

describe('report presentation', () => {
  it('verified: green badge and the tally the check computed, exact', () => {
    const badge = show(report(), true, [BIG, '3'])
    expect(badge.textContent).toBe('Verified')
    expect(badge.dataset.tone).toBe('green')
    const values = screen.getAllByTestId('tally-value')
    expect(values.map((v) => v.dataset.value)).toEqual([BIG, '3'])
    expect(values[0].textContent).toBe('76,861,433,640,456,465')
    expect(screen.queryByText(/differs from the tally the hub reports/)).toBeNull()
  })

  it('verified: flags a hub tally that differs from the check', () => {
    show(report(), true, ['76861433640456464', '3'])
    expect(screen.getByText(/differs from the tally the hub reports/)).toBeTruthy()
  })

  it('verified with a proven failure reads "verified: the election failed" and shows no tally', () => {
    const badge = show(report({ state: 'failed_inconsistent', tally: null }))
    expect(badge.textContent).toBe('Verified: the election failed')
    expect(badge.dataset.tone).not.toBe('green')
    expect(screen.queryByTestId('tally-value')).toBeNull()
    // Even if a faulty report carried a tally with a failed state, it is not shown.
    expect(presentReport(report({ state: 'failed_inconsistent' })).showTally).toBe(false)
  })

  it('a check against the hub list is never called verified, and is in the warning colour', () => {
    const badge = show(report({ trustSource: 'hub', trustListSha256: null }))
    expect(badge.textContent).toBe(SELF_CONSISTENCY_LABEL)
    expect(badge.textContent).toBe("Consistent with this hub's own warden list (not an independent check)")
    expect(badge.textContent?.toLowerCase()).not.toContain('verified')
    expect(badge.dataset.tone).toBe('orange')
    expect(badge.dataset.selfConsistency).toBe('true')
    expect(screen.getByText(/not independently verified/)).toBeTruthy()

    const failed = presentReport(report({ trustSource: 'hub', state: 'failed_inconsistent', tally: null }))
    expect(failed.label).toBe(SELF_CONSISTENCY_LABEL)
    expect(failed.tone).toBe('orange')
    expect(failed.summary).toContain('the election failed')
  })

  it('refuted: red badge, the reason, and no tally even if the report has one', () => {
    const badge = show(report({ verdict: 'refuted', error: 'aggregate check failed for warden 2' }))
    expect(badge.textContent).toBe('Refuted')
    expect(badge.dataset.tone).toBe('red')
    expect(screen.getByTestId('report-error').textContent).toBe('aggregate check failed for warden 2')
    expect(screen.queryByTestId('tally-value')).toBeNull()
  })

  it.each([
    ['incomplete', 'Incomplete', 'gray'],
    ['notClosed', 'Not closed yet', 'blue'],
    ['cancelled', 'Cancelled', 'gray'],
  ] as const)('%s: neutral badge, no tally, no pass notes', (verdict, label, tone) => {
    const badge = show(report({ verdict, tally: verdict === 'incomplete' ? ['1', '2'] : null }))
    expect(badge.textContent).toBe(label)
    expect(badge.dataset.tone).toBe(tone)
    expect(screen.queryByTestId('tally-value')).toBeNull()
    expect(screen.queryByLabelText('What this check covers')).toBeNull()
  })

  it('states the weaker guarantees of each kind of pass', () => {
    const notes = (r: VerificationReport, electionVerified?: boolean) => presentReport(r, { electionVerified }).notes.join(' ')
    expect(notes(report(), false)).toMatch(/Stock election: ballot validity and exclusions have weaker guarantees/)
    expect(notes(report(), true)).toMatch(/ballot validity rests on the wardens/)
    expect(notes(report({ checkKind: 'fullWithProofs', ballotProofsChecked: true }), true)).toMatch(/proof was re-checked/)
    expect(notes(report({ checkKind: 'light' }), true)).toMatch(/fewer than r dishonest wardens.*cannot tell why/)
    for (const r of [report(), report({ checkKind: 'light' }), report({ trustSource: 'hub' })]) {
      expect(notes(r, true)).toMatch(/does not show that every election is listed here, or that every submitted ballot was admitted/)
    }
    expect(notes(report({ trustSource: 'hub' }), true)).toMatch(/A hub that lies about its wardens passes this check/)
  })

  it('shows what became of a receipt', () => {
    const receipt = { pkgDigest: 'd1'.repeat(32), logged: true, final: false, excluded: false, counted: false }
    show(report({ receipt }))
    const fate = screen.getByTestId('receipt-fate')
    expect(fate.dataset.counted).toBe('false')
    expect(within(fate).getByText('Not counted')).toBeTruthy()
    expect(fate.textContent).toContain('the same voter cast a later ballot')
  })
})
