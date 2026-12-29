import type { Report } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { AUTO_CHECK_BYTES, checkOutcome, checksProofs, checkStart, proofBytes, proofsUnasked, sizeText } from './check'

const report = (over: Partial<Report> = {}): Report => ({
  verdict: 'verified',
  hubUrl: 'http://localhost:8700',
  electionId: 'aa'.repeat(32),
  paramsDigest: null,
  manifestHead: null,
  state: 'finished',
  tally: ['1', '2'],
  consistency: 'consistent',
  excludedCount: 0,
  partials: 2,
  countedCount: 3,
  checkKind: 'full',
  ballotProofsChecked: true,
  bodiesBoundByFreeze: true,
  warnings: [],
  receipt: null,
  trustSource: 'config',
  trustListSha256: 'ff',
  bytesReceived: 10,
  error: null,
  errorCode: null,
  ...over,
})

describe('checkStart', () => {
  it('starts by itself only for a small download', () => {
    expect(checkStart({ allowed: true, estimatedBytes: 40_000, ballotCount: 3 })).toBe('auto')
    expect(checkStart({ allowed: true, estimatedBytes: AUTO_CHECK_BYTES + 1, ballotCount: 3 })).toBe('ask')
  })

  it('goes by the number of ballots when the size is unknown', () => {
    expect(checkStart({ allowed: true, estimatedBytes: null, ballotCount: 200 })).toBe('auto')
    expect(checkStart({ allowed: true, estimatedBytes: null, ballotCount: 201 })).toBe('ask')
  })

  it('never runs a vote over the browser limit', () => {
    expect(checkStart({ allowed: false, estimatedBytes: 10, ballotCount: 1 })).toBe('too-large')
  })
})

describe('proofsUnasked', () => {
  it('checks the ballot proofs unasked only when their download fits the same budget', () => {
    // A proof is about 340 kB, which the served package sizes leave out.
    expect(proofsUnasked({ estimatedBytes: 14_000, ballotCount: 14 })).toBe(true)
    expect(proofsUnasked({ estimatedBytes: 15_000, ballotCount: 15 })).toBe(false)
    expect(proofsUnasked({ estimatedBytes: null, ballotCount: 14 })).toBe(true)
    expect(proofsUnasked({ estimatedBytes: null, ballotCount: 15 })).toBe(false)
    // The count alone still starts by itself; the proofs wait for a click.
    expect(checkStart({ allowed: true, estimatedBytes: 15_000, ballotCount: 15 })).toBe('auto')
  })

  it('quotes the proofs in the download it asks about', () => {
    expect(sizeText(proofBytes(15))).toBe('about 5.1 MB')
    expect(proofsUnasked({ estimatedBytes: 0, ballotCount: 2_001 })).toBe(false)
  })
})

describe('checkOutcome', () => {
  it('marks the totals checked only with a trusted list and the same numbers', () => {
    expect(checkOutcome(report(), ['1', '2'])).toEqual({ kind: 'checked', proofs: true, warnings: [], counted: 3, paramsDigest: null })
    expect(checkOutcome(report({ trustSource: 'user' }), ['1', '2'])).toEqual({ kind: 'checked', proofs: true, warnings: [], counted: 3, paramsDigest: null })
  })

  it('carries whether the ballot proofs were checked and the report’s warnings', () => {
    const skipped = report({ ballotProofsChecked: false, warnings: ['ballot proofs not checked'] })
    expect(checkOutcome(skipped, ['1', '2'])).toEqual({ kind: 'checked', proofs: false, warnings: ['ballot proofs not checked'], counted: 3, paramsDigest: null })
    expect(checkOutcome({ ...skipped, trustSource: 'hub' }, ['1', '2'])).toEqual({ kind: 'self', proofs: false, warnings: ['ballot proofs not checked'], counted: 3, paramsDigest: null })
  })

  it('checks every ballot proof only up to the browser limit', () => {
    expect(checksProofs(2_000)).toBe(true)
    expect(checksProofs(2_001)).toBe(false)
  })

  it('carries the params digest the check authenticated, to bind the description to', () => {
    expect(checkOutcome(report({ paramsDigest: 'cd'.repeat(32) }), ['1', '2'])).toMatchObject({ kind: 'checked', paramsDigest: 'cd'.repeat(32) })
    expect(checkOutcome(report({ paramsDigest: 'cd'.repeat(32) }), ['9'])).toMatchObject({ kind: 'differs', paramsDigest: 'cd'.repeat(32) })
  })

  it('never calls a hub-anchored check checked', () => {
    expect(checkOutcome(report({ trustSource: 'hub' }), ['1', '2'])).toEqual({ kind: 'self', proofs: true, warnings: [], counted: 3, paramsDigest: null })
  })

  it('reports other totals than the published ones, whatever the anchor', () => {
    expect(checkOutcome(report(), ['1', '3'])).toEqual({ kind: 'differs', tally: ['1', '2'], counted: 3, paramsDigest: null })
    expect(checkOutcome(report({ trustSource: 'hub' }), ['1'])).toEqual({ kind: 'differs', tally: ['1', '2'], counted: 3, paramsDigest: null })
  })

  it('gives no mark to a refuted, unfinished or failed check', () => {
    expect(checkOutcome(report({ verdict: 'refuted', error: 'bad signature' }), ['1', '2'])).toEqual({ kind: 'refuted', reason: 'bad signature' })
    expect(checkOutcome(report({ verdict: 'incomplete', error: 'network' }), ['1', '2'])).toEqual({ kind: 'incomplete', reason: 'network' })
    expect(checkOutcome(report({ verdict: 'notClosed' }), ['1', '2']).kind).toBe('incomplete')
    expect(checkOutcome(report({ state: 'failed_inconsistent' }), ['1', '2']).kind).toBe('incomplete')
    expect(checkOutcome(report({ tally: null }), ['1', '2']).kind).toBe('incomplete')
  })
})

describe('sizeText', () => {
  it('rounds for a reader', () => {
    expect(sizeText(40_300)).toBe('about 40 kB')
    expect(sizeText(7_250_000)).toBe('about 7.3 MB')
    expect(sizeText(null)).toBe('a large download')
  })
})
