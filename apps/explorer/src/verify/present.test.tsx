import { ChakraProvider } from '@chakra-ui/react'
import { cleanup, render, screen, within } from '@testing-library/react'
import { BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND_BY_FREEZE, PROOF_MS_PER_BALLOT, PROOFS_COUNTED_ONLY } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { ReportView } from '~components/verify/ReportView'
import { system } from '@vocdoni/wardens-ui'
import type { VerificationReport } from '~types/api'
import { REPLACED_ADVICE, REPLACED_NEXT, REPLACED_ORGANIZER } from '~verify/journey'
import {
  NO_POLICY_LABEL,
  NOT_COUNTED_LABEL,
  PROOFS_NOT_CHECKED_NOTE,
  RECEIPT_MISMATCH_LABEL,
  SELF_CONSISTENCY_LABEL,
  presentReport,
  proofCost,
  roughly,
} from '~verify/present'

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
  countedCount: 7,
  checkKind: 'full',
  ballotProofsChecked: false,
  bodiesBoundByFreeze: true,
  // The SDK attaches it to every full pass that did not check the proofs.
  warnings: [BALLOT_PROOFS_NOT_CHECKED],
  receipt: null,
  trustSource: 'user',
  trustListSha256: 'ab'.repeat(32),
  bytesReceived: 2048,
  error: null,
  errorCode: null,
  ...over,
})

const show = (r: VerificationReport, matchesPublished?: boolean) => {
  render(
    <ChakraProvider value={system}>
      <ReportView report={r} matchesPublished={matchesPublished} />
    </ChakraProvider>
  )
  return screen.getByTestId('verdict-badge')
}

describe('report presentation', () => {
  it('verified: a green badge that says what was verified, and never a tally of its own', () => {
    const badge = show(report(), true)
    expect(badge.textContent).toBe('The count is correct')
    expect(badge.dataset.tone).toBe('green')
    expect(screen.queryByTestId('tally-value')).toBeNull()
    expect(screen.queryByText(BIG)).toBeNull()
    expect(screen.getByTestId('check-match').dataset.match).toBe('true')
    expect(screen.getByTestId('check-match').textContent).toContain('matches the published results')
  })

  it('verified: says when the check differs from the published results', () => {
    show(report(), false)
    expect(screen.getByTestId('check-match').dataset.match).toBe('false')
    expect(screen.getByTestId('check-match').textContent).toMatch(/differs from the published results/)
    expect(screen.queryByText(/matches the published results/)).toBeNull()
  })

  it('a check that is not about published totals says nothing about a match', () => {
    show(report())
    expect(screen.queryByTestId('check-match')).toBeNull()
    cleanup()
    show(report({ verdict: 'refuted', error: 'x' }), true)
    expect(screen.queryByTestId('check-match')).toBeNull()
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

  it('states what each kind of pass covers, in plain words and in the protocol’s terms', () => {
    const notes = (r: VerificationReport) => presentReport(r).notes.join(' ')
    const audit = (r: VerificationReport) => presentReport(r).auditorNotes.join(' ')
    expect(notes(report())).toMatch(/^Ballot proofs not checked in this browser: ballot validity rests on the hub and the wardens/)
    expect(audit(report())).toMatch(/Ballot proofs not checked by this run/)
    const proven = report({ checkKind: 'fullWithProofs', ballotProofsChecked: true, warnings: [] })
    expect(notes(proven)).toMatch(/proof was re-checked/)
    expect(notes(proven)).not.toMatch(/not checked/)
    expect(notes(report({ checkKind: 'light' }))).toMatch(/cannot tell why/)
    expect(audit(report({ checkKind: 'light' }))).toMatch(/fewer than r dishonest wardens/)
    for (const r of [report(), report({ checkKind: 'light' }), report({ trustSource: 'hub' })]) {
      expect(notes(r)).toMatch(/It cannot show that the hub lists every election, or that it logged every ballot sent to it/)
      expect(audit(r)).toMatch(/does not show that every election is listed here, or that every submitted ballot was admitted/)
      expect(notes(r) + audit(r)).not.toMatch(/stock/i)
    }
    expect(notes(report({ trustSource: 'hub' }))).toMatch(/A hub that lies about its wardens passes this check/)
  })

  it('a pass without the ballot proofs says "ballot proofs not checked" (AC13)', () => {
    show(report())
    expect(screen.getByTestId('verdict-caveat').textContent).toBe(PROOFS_NOT_CHECKED_NOTE)
    expect(screen.getByTestId('verification-report').textContent?.toLowerCase()).toContain('ballot proofs not checked')
    expect(screen.getAllByTestId('verifier-term').map((n) => n.textContent)).toContain(BALLOT_PROOFS_NOT_CHECKED)
    expect(within(screen.getByTestId('report-warnings')).getByTestId('verifier-plain').textContent).toMatch(/did not check each ballot’s proof that it follows the voting rules/)
    cleanup()
    show(report({ checkKind: 'fullWithProofs', ballotProofsChecked: true, warnings: [] }))
    expect(screen.queryByTestId('verdict-caveat')).toBeNull()
    expect(screen.getByTestId('verification-report').textContent).not.toMatch(/proofs not checked/i)
    expect(screen.getByTestId('verification-report').textContent).toContain('Whole election, every ballot proof')
  })

  it('a proof check on an election whose hub serves no policy is incomplete, and says why', () => {
    const noPolicy = report({
      verdict: 'incomplete',
      checkKind: 'fullWithProofs',
      state: null,
      tally: null,
      warnings: [],
      error: `${BALLOT_PROOFS_NOT_CHECKED}: the hub serves no ballot policy for this election`,
      errorCode: 'no_ballot_policy',
    })
    const badge = show(noPolicy)
    expect(badge.textContent).toBe(NO_POLICY_LABEL)
    expect(badge.dataset.tone).toBe('gray')
    expect(screen.getByTestId('verification-report').textContent).toContain('This hub serves no ballot policy for this election')
    expect(screen.queryByTestId('check-match')).toBeNull()
    // The code decides, not the words: the same text without it stays a plain incomplete.
    expect(presentReport({ ...noPolicy, errorCode: null }).label).toBe('Incomplete')
    expect(presentReport({ ...noPolicy, error: 'log: the connection closed', errorCode: null }).label).toBe('Incomplete')
  })

  it('estimates what checking the ballot proofs costs before it runs', () => {
    // The SDK's figures, so the explorer and the SDK guides quote one number.
    expect(proofCost(10)).toEqual({ bytes: 4_500_000, ms: 10 * PROOF_MS_PER_BALLOT })
    expect(PROOF_MS_PER_BALLOT).toBe(9)
    expect(roughly(proofCost(10).ms)).toBe('under a second')
    expect(roughly(proofCost(2_000).ms)).toBe('about 18 seconds')
    expect(roughly(proofCost(100_000).ms)).toBe('about 15 minutes')
  })

  it('keeps the summary of a pass free of protocol terms', () => {
    expect(presentReport(report()).summary).not.toMatch(/custody|certificate|counted set|params/)
    expect(presentReport(report({ checkKind: 'light' })).summary).not.toMatch(/freeze|params/)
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
    // Replaced by the voter's own later ballot: said so, in a neutral tone, with what to do.
    expect(within(fate).getByText('Replaced by a newer vote from the same voter')).toBeTruthy()
    expect(fate.dataset.tone).toBe('gray')
    expect(fate.textContent).toContain('the same voter cast a later ballot')
    expect(within(fate).getByTestId('replaced-advice').textContent).toBe(REPLACED_ADVICE)
  })

  it('a replaced ballot is said before the verdict, which is labelled as the election’s', () => {
    const badge = show(report({ receipt: receipt() }))
    const fate = screen.getByTestId('receipt-fate')
    expect(fate.compareDocumentPosition(badge) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getByTestId('verdict-scope').textContent).toBe('The election as a whole')
    expect(within(fate).getByTestId('replaced-next').textContent).toBe(REPLACED_NEXT)
    // The one thing to do comes last, and only for a voter who did not vote again.
    expect(fate.lastElementChild?.previousElementSibling?.textContent).toBe(REPLACED_ORGANIZER)
    // The limit of a pass without proofs sits with the verdict, once, not in the small print under it.
    expect(screen.getByTestId('verdict-caveat').textContent).toMatch(/^Ballot proofs not checked/)
    expect(screen.getByLabelText('What this check covers').textContent).not.toMatch(/Ballot proofs not checked/)
  })

  it('an excluded ballot stays a red "Not counted", with no revote advice', () => {
    show(report({ receipt: receipt({ finalForVoter: true, excluded: true }) }))
    const fate = screen.getByTestId('receipt-fate')
    expect(within(fate).getByText('Not counted')).toBeTruthy()
    expect(fate.dataset.tone).toBe('red')
    expect(within(fate).queryByTestId('replaced-advice')).toBeNull()
  })

  it('a light check that proves a receipt not counted is never a green pass', () => {
    const light = receipt({ logged: null, finalForVoter: null, excluded: null })
    const badge = show(report({ checkKind: 'light', receipt: light }))
    expect(badge.textContent).toBe(NOT_COUNTED_LABEL)
    expect(badge.textContent).toBe('Checked: this ballot is not counted')
    expect(badge.dataset.tone).toBe('orange')
    expect(screen.getByTestId('receipt-fate').textContent).toContain('The light check cannot tell why')
    const counted = presentReport(report({ checkKind: 'light', receipt: { ...light, counted: true } }))
    expect([counted.label, counted.tone]).toEqual(['The signed list of counted ballots is genuine', 'green'])
  })

  it('a receipt never logged is explained by its absence alone', () => {
    // Even with false, not null, in the fields an unlogged package cannot have.
    show(report({ receipt: receipt({ logged: false, batchNo: null, position: null, finalForVoter: false, excluded: true }) }))
    const fate = screen.getByTestId('receipt-fate')
    expect(fate.textContent).toContain('It is not one of the counted ballots: it is not in the election’s log.')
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

  it('names the partial sums consistency in words, and says what it means', () => {
    show(report({ consistency: 'noCrossCheck' }))
    expect(screen.getByText('no cross-check')).toBeTruthy()
    expect(screen.queryByText('noCrossCheck')).toBeNull()
    expect(screen.getByTestId('report-consistency').textContent).toMatch(/no cross-check.*Exactly the minimum number of wardens published a piece of the count/)
    cleanup()
    // A proven failure carries the same field as a placeholder: it is never read as a missing cross-check.
    show(report({ state: 'failed_inconsistent', tally: null, consistency: 'noCrossCheck' }))
    expect(screen.getByTestId('report-consistency').textContent).toMatch(/^inconsistent.*do not agree/)
  })

  it('a proof check says which ballots it left out: in plain words on the page, with the term for auditors', () => {
    const proven = report({ checkKind: 'fullWithProofs', ballotProofsChecked: true, warnings: [PROOFS_COUNTED_ONLY] })
    show(proven)
    const covers = screen.getByLabelText('What this check covers').textContent ?? ''
    expect(covers).toContain('Every counted ballot’s validity proof was re-checked in this browser.')
    expect(covers).toMatch(/Ballots that do not count, because the same voter replaced them with a later ballot or because they were excluded, were not checked again/)
    expect(covers).not.toContain(PROOFS_COUNTED_ONLY)
    const warning = screen.getByTestId('report-warning')
    expect(within(warning).getByTestId('verifier-term').textContent).toBe('proofs checked for the counted set only')
    expect(within(warning).getByTestId('verifier-plain').textContent).toMatch(/^The proofs of the ballots that count were checked\./)
  })

  it('says whether the freeze binds the counted ballots, and explains a legacy freeze', () => {
    show(report())
    expect(screen.getByTestId('report-bodies-bound').dataset.bound).toBe('true')
    expect(screen.getByTestId('report-bodies-bound').textContent).toMatch(/^yes.*proofs root/)
    cleanup()
    show(report({ bodiesBoundByFreeze: false, warnings: [BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND_BY_FREEZE] }))
    expect(screen.getByTestId('report-bodies-bound').textContent).toMatch(/^no.*before protocol 14/)
    expect(screen.getAllByTestId('verifier-term').map((n) => n.textContent)).toContain('bodies not bound by the freeze')
    expect(screen.getByLabelText('What this check covers').textContent).toMatch(/This election was counted before protocol 14/)
    cleanup()
    show(report({ verdict: 'cancelled', bodiesBoundByFreeze: null, warnings: [] }))
    expect(screen.queryByTestId('report-bodies-bound')).toBeNull()
  })
})
