import { PROOF_BYTES_PER_BALLOT, WardensSDK } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { bodiesBoundRow, protocolRows } from '~election/protocol'

const sdk = { protocol: 14, proofSuite: [0xb6, 0xc6] as const }
const row = (rows: ReturnType<typeof protocolRows>, id: string) => rows.find((r) => r.id === id)

describe('protocol rows of the technical view', () => {
  it('shows the hub’s protocol version against the verifier’s', () => {
    const same = protocolRows({ hubProtocol: 14, sdk, plan: undefined })
    expect(row(same, 'hub-protocol')).toMatchObject({ value: '14', note: 'The same version this explorer’s verifier speaks.' })
    const older = protocolRows({ hubProtocol: 13, sdk, plan: undefined })
    expect(row(older, 'hub-protocol')?.value).toBe('13')
    expect(row(older, 'hub-protocol')?.note).toMatch(/verifier speaks protocol 14, so a check here may not run/)
    const unknown = protocolRows({ hubProtocol: undefined, sdk, plan: undefined })
    expect(row(unknown, 'hub-protocol')).toMatchObject({ value: '—', note: 'This explorer’s verifier speaks protocol 14.' })
  })

  it('names the verifier’s proof suite as the current one, and never as the election’s', () => {
    const suite = row(protocolRows({ hubProtocol: 14, sdk, plan: undefined }), 'proof-suite')
    expect(suite?.value).toBe('b6c6')
    expect(suite?.label).toBe('Proof suite of this explorer’s verifier')
    expect(suite?.note).toMatch(/does not say which suite an election uses/)
    // The build's own suite: the fixture above is not what decides the page.
    expect(row(protocolRows({ hubProtocol: 14, sdk: WardensSDK.protocol, plan: undefined }), 'proof-suite')?.value).toMatch(/^[0-9a-f]{4}$/)
  })

  it('gives the mean sealed ballot and the proof estimate, each said to be about', () => {
    const rows = protocolRows({ hubProtocol: 14, sdk, plan: { estimatedBytes: 9 * 21_504, ballotCount: 9 } })
    expect(row(rows, 'ballot-size')).toMatchObject({ value: 'about 21.0 kB each', note: 'The mean of the first batch, without the proof.' })
    expect(PROOF_BYTES_PER_BALLOT).toBe(600_000)
    expect(row(rows, 'proof-size')?.value).toBe('about 585.9 kB each')
    expect(row(rows, 'proof-size')?.note).toMatch(/downloaded only by a check that verifies them/)
  })

  it('has no ballot size without an estimate or without ballots', () => {
    for (const plan of [undefined, { estimatedBytes: null, ballotCount: 9 }, { estimatedBytes: 0, ballotCount: 0 }]) {
      expect(row(protocolRows({ hubProtocol: 14, sdk, plan }), 'ballot-size')?.value).toBe('—')
    }
  })
})

describe('the freeze and the counted ballots', () => {
  it('says yes or no only from a check, and says so without one', () => {
    expect(bodiesBoundRow(true)).toMatchObject({ value: 'Yes' })
    expect(bodiesBoundRow(true).note).toMatch(/Found by the check in this browser.*carries the proofs root/)
    expect(bodiesBoundRow(false)).toMatchObject({ value: 'No' })
    expect(bodiesBoundRow(false).note).toMatch(/before protocol 14/)
    for (const none of [null, undefined]) {
      expect(bodiesBoundRow(none).value).toBe('Not checked yet')
      expect(bodiesBoundRow(none).note).toMatch(/does not serve the root itself/)
    }
  })
})
