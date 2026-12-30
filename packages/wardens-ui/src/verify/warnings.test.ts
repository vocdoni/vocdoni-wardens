import { BALLOT_PROOFS_NOT_CHECKED, BODIES_NOT_BOUND_BY_FREEZE, PROOFS_COUNTED_ONLY } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { consistencyText, warningText } from './warnings'

describe('warningText', () => {
  it('says what "counted set only" leaves out: replaced and excluded ballots were not checked again', () => {
    const text = warningText(PROOFS_COUNTED_ONLY)
    expect(text).toEqual({
      plain:
        'The proofs of the ballots that count were checked. Ballots that do not count, because the same voter replaced them with a later ballot or because they were excluded, were not checked again, and the hub may no longer keep their proofs. They add nothing to the totals.',
      term: 'proofs checked for the counted set only',
      known: true,
    })
    expect(text.plain).not.toMatch(/counted set|superseded/)
  })

  it('explains every warning the SDK names, and keeps the verifier’s term', () => {
    for (const code of [BALLOT_PROOFS_NOT_CHECKED, PROOFS_COUNTED_ONLY, BODIES_NOT_BOUND_BY_FREEZE]) {
      const text = warningText(code)
      expect(text.known).toBe(true)
      expect(text.term).toBe(code)
      expect(text.plain).not.toContain(code)
      expect(text.plain).toMatch(/^[A-Z].*\.$/)
    }
    expect(warningText(BALLOT_PROOFS_NOT_CHECKED).plain).toMatch(/did not check each ballot’s proof/)
    expect(warningText(BODIES_NOT_BOUND_BY_FREEZE).plain).toMatch(/before protocol 14.*did not sign a fingerprint of the counted ballots’ contents/)
  })

  it('names the server by the app’s own word', () => {
    expect(warningText(PROOFS_COUNTED_ONLY, 'voting service').plain).toMatch(/the voting service may no longer keep their proofs/)
    for (const code of [BALLOT_PROOFS_NOT_CHECKED, PROOFS_COUNTED_ONLY, BODIES_NOT_BOUND_BY_FREEZE]) {
      expect(warningText(code, 'voting service').plain).not.toMatch(/\bhub\b/)
    }
  })

  it('matches a known warning by its start, and keeps the detail the verifier added in the term', () => {
    const text = warningText(`${BALLOT_PROOFS_NOT_CHECKED}: 12 ballots`)
    expect(text.known).toBe(true)
    expect(text.term).toBe('ballot proofs not checked: 12 ballots')
  })

  it('quotes a warning it does not know instead of guessing', () => {
    expect(warningText('a new thing')).toEqual({ plain: 'The check also reported: “a new thing”.', term: 'a new thing', known: false })
  })
})

describe('consistencyText', () => {
  it('says what "no cross-check" means and what was still checked', () => {
    const text = consistencyText({ consistency: 'noCrossCheck', state: 'finished' })
    expect(text?.term).toBe('no cross-check')
    expect(text?.plain).toMatch(/^Exactly the minimum number of wardens published a piece of the count, so there was no spare piece to compare/)
    expect(text?.plain).toMatch(/still checked against the sums the wardens signed/)
  })

  it('says that a cross-check ran and agreed', () => {
    expect(consistencyText({ consistency: 'consistent', state: 'finished' })).toMatchObject({
      term: 'consistent',
      plain: 'More wardens published a piece of the count than the minimum needed, and all the pieces agree.',
    })
  })

  it('never reads a proven failure as a missing cross-check', () => {
    const text = consistencyText({ consistency: 'noCrossCheck', state: 'failed_inconsistent' })
    expect(text?.term).toBe('inconsistent')
    expect(text?.plain).toMatch(/do not agree, so there are no totals/)
  })

  it('says nothing when the report does not', () => {
    expect(consistencyText({ consistency: null, state: null })).toBeNull()
  })
})
