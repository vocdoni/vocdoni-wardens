import { ChakraProvider } from '@chakra-ui/react'
import { cleanup, render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { FieldTally } from '~api/hooks'
import { ReportView } from '~components/verify/ReportView'
import { system } from '@vocdoni/wardens-ui'
import type { BallotPolicy, VerificationReport } from '~types/api'
import { NOT_COUNTED_LABEL, RECEIPT_MISMATCH_LABEL, SELF_CONSISTENCY_LABEL, presentReport } from '~verify/present'

const BIG = '76861433640456465'

const report = (over: Partial<VerificationReport> = {}): VerificationReport => ({
  verdict: 'verified',
  hubUrl: 'http://a.test:8700',
  electionId: 'e1'.repeat(32),
  paramsDigest: 'p1'.repeat(32),
  verifiedElection: true,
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
  errorCode: null,
  ...over,
})

const POLICY: BallotPolicy = {
  electionId: 'e1'.repeat(32),
  paramsDigest: 'p1'.repeat(32),
  sha256: 's1'.repeat(32),
  policyDigest: 'd1'.repeat(32),
  rulesDigest: 'r1'.repeat(32),
  maxWeight: 4n,
  mode: {
    numFields: 3,
    minValue: 0n,
    maxValue: 3n,
    uniqueValues: false,
    costExponent: 1,
    maxValueSum: 6n,
    minValueSum: 0n,
    costFromWeight: false,
    weighted: true,
  },
  packing: { bits: 20, slots: 2, lanes: 2 },
}

const tallyOf = (label: string) =>
  within(screen.getByLabelText(label))
    .getAllByTestId('tally-value')
    .map((v) => v.dataset.value)

const show = (r: VerificationReport, hubTally?: string[] | null, fields: FieldTally = { status: 'plain' }) => {
  render(
    <ChakraProvider value={system}>
      <ReportView report={r} hubTally={hubTally} fields={fields} />
    </ChakraProvider>
  )
  return screen.getByTestId('verdict-badge')
}

describe('report presentation', () => {
  it('verified: green badge and the tally the check computed, exact', () => {
    const badge = show(report(), [BIG, '3'])
    expect(badge.textContent).toBe('Verified')
    expect(badge.dataset.tone).toBe('green')
    const values = screen.getAllByTestId('tally-value')
    expect(values.map((v) => v.dataset.value)).toEqual([BIG, '3'])
    expect(values[0].textContent).toBe('76,861,433,640,456,465')
    expect(screen.queryByText(/differs from the tally the hub reports/)).toBeNull()
  })

  it('verified: flags a hub tally that differs from the check', () => {
    show(report(), ['76861433640456464', '3'])
    expect(screen.getByText(/differs from the tally the hub reports/)).toBeTruthy()
  })

  it('verified election: the decoded fields are the tally, the packed lanes a detail', () => {
    const decoded: FieldTally = { status: 'decoded', fields: ['9', '7', '4'], policy: POLICY, authenticated: true }
    show(report(), [BIG, '3'], decoded)
    expect(tallyOf('Tally computed by the check')).toEqual(['9', '7', '4'])
    expect(screen.getByLabelText('Tally computed by the check').dataset.tallyUnit).toBe('field')
    // The lanes are still there, named as lanes, and still what is compared with the hub's.
    expect(tallyOf('Packed lanes computed by the check')).toEqual([BIG, '3'])
    expect(within(screen.getByLabelText('Packed lanes computed by the check')).getByText('Lane 0')).toBeTruthy()
    expect(screen.getByTestId('tally-decoded').dataset.authenticated).toBe('true')
    expect(screen.getByText(/policy bound to the parameters this check authenticated/)).toBeTruthy()
    expect(screen.queryByText(/differs from the tally the hub reports/)).toBeNull()
  })

  it('verified election: a tally that cannot be decoded is shown as lanes and says so', () => {
    show(report(), [BIG, '3'], { status: 'unavailable', reason: 'this hub serves no ballot policy for the election' })
    expect(screen.queryByLabelText('Tally computed by the check')).toBeNull()
    expect(tallyOf('Packed lanes computed by the check')).toEqual([BIG, '3'])
    expect(screen.getByText('Shown as packed lanes, not ballot fields')).toBeTruthy()
    expect(screen.getByText(/this hub serves no ballot policy/)).toBeTruthy()
    expect(screen.queryByText('Field 0')).toBeNull()
  })

  it('verified election: a self-consistency run does not call its decoded fields authenticated', () => {
    const decoded: FieldTally = { status: 'decoded', fields: ['9', '7', '4'], policy: POLICY, authenticated: true }
    show(report({ trustSource: 'hub', trustListSha256: null }), undefined, decoded)
    expect(screen.getByText(/policy of the parameters this check read from the hub/)).toBeTruthy()
    expect(screen.queryByText(/this check authenticated/)).toBeNull()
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

  it('states the weaker guarantees of each kind of pass, from the authenticated params', () => {
    const notes = (r: VerificationReport) => presentReport(r).notes.join(' ')
    const stock = /Stock election: ballot validity and exclusions have weaker guarantees/
    expect(notes(report({ verifiedElection: false }))).toMatch(stock)
    expect(notes(report())).toMatch(/ballot validity rests on the wardens/)
    expect(notes(report({ checkKind: 'fullWithProofs', ballotProofsChecked: true }))).toMatch(/proof was re-checked/)
    expect(notes(report({ checkKind: 'light' }))).toMatch(/fewer than r dishonest wardens.*cannot tell why/)
    for (const r of [report(), report({ checkKind: 'light' }), report({ trustSource: 'hub' })]) {
      expect(notes(r)).toMatch(/does not show that every election is listed here, or that every submitted ballot was admitted/)
    }
    expect(notes(report({ trustSource: 'hub' }))).toMatch(/A hub that lies about its wardens passes this check/)
    // Without authenticated params no stock-or-verified caveat is guessed.
    expect(notes(report({ verifiedElection: null }))).not.toMatch(/Stock election|rests on the wardens/)
  })

  const receipt = (over: Partial<NonNullable<VerificationReport['receipt']>> = {}) => ({
    pkgDigest: 'd1'.repeat(32),
    logged: true,
    batchNo: 0,
    position: 2,
    voterId: null,
    finalForVoter: false,
    excluded: false,
    counted: false,
    pinned: true,
    countedIndex: null,
    countedTotal: null,
    ...over,
  })

  it('shows what became of a receipt', () => {
    show(report({ receipt: receipt() }))
    const fate = screen.getByTestId('receipt-fate')
    expect(fate.dataset.counted).toBe('false')
    expect(within(fate).getByText('Not counted')).toBeTruthy()
    expect(fate.textContent).toContain('the same voter cast a later ballot')
  })

  it('a light check that proves a receipt not counted is never a green "Verified"', () => {
    const light = receipt({ logged: null, finalForVoter: null, excluded: null })
    const badge = show(report({ checkKind: 'light', receipt: light }))
    expect(badge.textContent).toBe(NOT_COUNTED_LABEL)
    expect(badge.textContent).toBe('Checked: not in the counted set')
    expect(badge.dataset.tone).toBe('orange')
    expect(screen.getByTestId('receipt-fate').textContent).toContain('The light check cannot tell why')
    const counted = presentReport(report({ checkKind: 'light', receipt: { ...light, counted: true } }))
    expect([counted.label, counted.tone]).toEqual(['Verified', 'green'])
  })

  it('a receipt never logged is explained by its absence alone', () => {
    // Even with false, not null, in the fields an unlogged package cannot have.
    show(report({ receipt: receipt({ logged: false, batchNo: null, position: null, finalForVoter: false, excluded: true }) }))
    const fate = screen.getByTestId('receipt-fate')
    expect(fate.textContent).toContain('It is not in the counted set: it is not in the election’s log.')
    expect(fate.textContent).not.toContain('later ballot')
    expect(fate.textContent).not.toContain('excluded')
  })

  it('a self-consistency run never shows a green "Counted", whatever the fate', () => {
    for (const counted of [true, false]) {
      show(report({ trustSource: 'hub', trustListSha256: null, receipt: receipt({ counted, finalForVoter: counted }) }))
      const fate = screen.getByTestId('receipt-fate')
      expect(fate.dataset.tone).toBe('orange')
      const fateLabel = counted ? 'Counted' : 'Not counted'
      expect(within(fate).getByText(`${fateLabel} according to this hub's own warden list`)).toBeTruthy()
      expect(within(fate).queryByText(fateLabel)).toBeNull()
      expect(fate.textContent).toContain("By the hub's own warden list,")
      expect(fate.textContent).toContain('This is not an independent check.')
      cleanup()
    }
  })

  it('a receipt that does not match the signed parameters is a warning, never refuted', () => {
    const mismatch = {
      verdict: 'incomplete' as const,
      state: null,
      tally: null,
      receipt: null,
      error: "the receipt's params are not the params the trusted wardens and the organizer signed for this election",
      errorCode: 'receipt_params_mismatch' as const,
    }
    for (const checkKind of ['light', 'full'] as const) {
      const badge = show(report({ ...mismatch, checkKind }))
      expect(badge.textContent).toBe(RECEIPT_MISMATCH_LABEL)
      expect(badge.textContent).toBe("This receipt does not match the election's signed parameters")
      expect(badge.dataset.tone).toBe('orange')
      expect(screen.queryByText('Refuted')).toBeNull()
      cleanup()
    }
    // Only the typed code counts: the same text without it is a plain incomplete run.
    expect(presentReport(report({ ...mismatch, errorCode: null })).label).toBe('Incomplete')
  })

  it('shows a receipt fate only from a verified report', () => {
    show(report({ verdict: 'incomplete', receipt: receipt() }))
    expect(screen.queryByTestId('receipt-fate')).toBeNull()
  })

  it('names the partial sums consistency in words', () => {
    show(report({ consistency: 'noCrossCheck' }))
    expect(screen.getByText('no cross-check')).toBeTruthy()
    expect(screen.queryByText('noCrossCheck')).toBeNull()
  })
})
