import { PROOF_BYTES_PER_BALLOT, WardensSDK } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { proofsRootRow, protocolRows } from '~election/protocol'

const sdk = { protocol: 14, proofSuite: [0xb6, 0xc6] as const }
const CURRENT = { suite: 'b6c6', legacy: false }
const rows = (over: Partial<Parameters<typeof protocolRows>[0]> = {}) => protocolRows({ hubProtocol: 14, sdk, suite: CURRENT, plan: undefined, ...over })
const row = (list: ReturnType<typeof protocolRows>, id: string) => list.find((r) => r.id === id)

describe('protocol rows of the technical view', () => {
  it('shows the hub’s protocol version against the verifier’s', () => {
    expect(row(rows(), 'hub-protocol')).toMatchObject({ value: '14', note: 'The same version this explorer’s verifier speaks.' })
    const older = rows({ hubProtocol: 13 })
    expect(row(older, 'hub-protocol')?.value).toBe('13')
    expect(row(older, 'hub-protocol')?.note).toMatch(/verifier speaks protocol 14, so a check here may not run/)
    expect(row(rows({ hubProtocol: undefined }), 'hub-protocol')).toMatchObject({ value: '—', note: 'This explorer’s verifier speaks protocol 14.' })
  })

  it('names the election’s own proof suite: current, or an earlier one that is still verified', () => {
    const current = row(rows(), 'proof-suite')
    expect(current).toMatchObject({ label: 'Proof suite of this election', value: 'b6c6 (current)' })
    expect(current?.note).toBe('The version of the ballot proofs this election uses: the one new elections get.')
    const legacy = row(rows({ suite: { suite: 'b6c5', legacy: true } }), 'proof-suite')
    expect(legacy?.value).toBe('b6c5 (earlier suite)')
    expect(legacy?.note).toMatch(/earlier version of the ballot proofs\. They are still verified; new elections use suite b6c6\./)
  })

  it('says why there is no suite: no stored policy, or a hub that does not report it', () => {
    const lost = row(rows({ suite: null }), 'proof-suite')
    expect(lost).toMatchObject({ value: '—', note: 'The hub holds no ballot policy for this election, so it cannot name the suite.' })
    const older = row(rows({ suite: undefined }), 'proof-suite')
    expect(older?.value).toBe('—')
    expect(older?.note).toMatch(/^This hub does not report it\. New elections use suite b6c6\.$/)
    // The current suite named there is the build's own.
    expect(row(rows({ suite: undefined, sdk: WardensSDK.protocol }), 'proof-suite')?.note).toMatch(/use suite [0-9a-f]{4}\.$/)
  })

  it('gives the mean sealed ballot and the proof estimate, each said to be about', () => {
    const sized = rows({ plan: { estimatedBytes: 9 * 21_504, ballotCount: 9 } })
    expect(row(sized, 'ballot-size')).toMatchObject({ value: 'about 21.0 kB each', note: 'The mean of the first batch, without the proof.' })
    expect(PROOF_BYTES_PER_BALLOT).toBe(450_000)
    expect(row(sized, 'proof-size')?.value).toBe('about 439.5 kB each')
    expect(row(sized, 'proof-size')?.note).toMatch(/downloaded only by a check that verifies them/)
  })

  it('has no ballot size without an estimate or without ballots', () => {
    for (const plan of [undefined, { estimatedBytes: null, ballotCount: 9 }, { estimatedBytes: 0, ballotCount: 0 }]) {
      expect(row(rows({ plan }), 'ballot-size')?.value).toBe('—')
    }
  })
})

describe('the proofs root of the freeze', () => {
  const ROOT = 'ab'.repeat(32)

  it('shows the root the hub reports, and what a check adds to it', () => {
    const unchecked = proofsRootRow(ROOT, undefined)
    expect(unchecked).toMatchObject({ label: 'Proofs root of the freeze', hash: ROOT, value: ROOT })
    expect(unchecked.note).toMatch(/^A fingerprint of the counted ballots’ contents, which the wardens sign in the freeze\. Shown as the hub reports it/)
    const checked = proofsRootRow(ROOT, true)
    expect(checked.hash).toBe(ROOT)
    // A check finds that the freeze carries a root; it never sees this value.
    expect(checked.note).toMatch(/confirmed that the signed freeze carries a root; it does not compare this value\.$/)
  })

  it('says a freeze from before protocol 14 has none', () => {
    const none = proofsRootRow(null, null)
    expect(none).toMatchObject({ value: 'None', note: 'This freeze is from before protocol 14: it does not bind the counted ballots’ contents.' })
    expect(none.hash).toBeUndefined()
    expect(proofsRootRow(null, false).note).toMatch(/before protocol 14.*The check in this browser found the same\.$/)
  })

  it('warns when the hub and the check disagree', () => {
    expect(proofsRootRow(ROOT, false).note).toMatch(/check in this browser found a freeze without one\. Do not rely on this value\./)
    const hidden = proofsRootRow(null, true)
    expect(hidden.value).toBe('None')
    expect(hidden.note).toMatch(/found a freeze that carries one\. Do not rely on what this hub reports\./)
  })

  it('falls back to the check alone on a hub that does not report the root', () => {
    expect(proofsRootRow(undefined, undefined)).toMatchObject({ value: 'Not reported' })
    expect(proofsRootRow(undefined, true)).toMatchObject({ value: 'Present' })
    expect(proofsRootRow(undefined, true).note).toMatch(/This hub does not report its value/)
    expect(proofsRootRow(undefined, false)).toMatchObject({ value: 'None' })
    for (const bound of [undefined, true, false]) expect(proofsRootRow(undefined, bound).hash).toBeUndefined()
  })
})
