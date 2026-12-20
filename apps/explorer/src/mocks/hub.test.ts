import { HubNetworkError, WardensSDK, stateCount, ELECTION_STATES } from '@vocdoni/wardens-sdk'
import { beforeAll, describe, expect, it } from 'vitest'
import { MOCK_HUBS, mockElection, mockPolicyElection, pkgDigestAt } from '~mocks/fixtures'
import { answerMockHub } from '~mocks/hub'
import { installMockHubs } from '~mocks/install'

const [main, second] = MOCK_HUBS

describe('mock hubs, read through the SDK', () => {
  beforeAll(() => installMockHubs())

  it('covers every election state on each hub, and pages the list', async () => {
    const sdk = new WardensSDK({ hubUrl: main.url })
    const info = await sdk.api.info()
    expect(info).toMatchObject({ protocolVersion: WardensSDK.protocol.protocol, envelopeVersion: WardensSDK.protocol.envelope })
    expect(ELECTION_STATES.every((state) => stateCount(info, state) > 0)).toBe(true)
    const first = await sdk.api.elections.list()
    expect(first.pagination).toMatchObject({ totalItems: 33, lastPage: 1, nextPage: 1, previousPage: null })
    expect(first.elections).toHaveLength(20)
    await expect(sdk.api.elections.list({ page: 2 })).rejects.toMatchObject({ apiCode: 4043, status: 404 })

    const secondInfo = await new WardensSDK({ hubUrl: second.url }).api.info()
    expect(secondInfo).not.toHaveProperty('verified')
    expect(ELECTION_STATES.every((state) => stateCount(secondInfo, state) > 0)).toBe(true)
  })

  it('serves every election’s policy, except one whose hub lost it', () => {
    const policyOf = (hub: typeof main, key: string) =>
      answerMockHub(hub, `/v1/elections/${mockElection(hub, key).electionId}/policy`, new URLSearchParams())
    for (const hub of MOCK_HUBS) {
      const e = mockElection(hub, 'main')
      const served = policyOf(hub, 'main')
      expect(served?.status).toBe(200)
      expect(mockPolicyElection(served?.bytes as Uint8Array)).toBe(e)
      // The lanes pack more fields than there are lanes: the result page has something to decode.
      expect(e.fieldTally?.length).toBe(e.policy?.mode.numFields)
      expect(e.tally?.length).toBe(e.policy?.packing.lanes)
      expect(e.numFields).toBe(e.policy?.packing.lanes)
    }
    // A described election's policy is its layout's mode.
    expect(mockElection(main, 'motions').policy?.mode).toMatchObject({ numFields: 6, maxValue: '1', minValueSum: '0', maxValueSum: '6' })
    expect(mockElection(main, 'days').policy?.mode).toMatchObject({ numFields: 3, maxValue: '2', uniqueValues: true, maxValueSum: '3' })
    expect(policyOf(second, 'many-proofs')?.status).toBe(404)
  })

  it('serves superseded, excluded and counted ballots, complaints and an exact u64', async () => {
    const sdk = new WardensSDK({ hubUrl: second.url })
    const e = mockElection(second, 'main')
    const old = await sdk.api.elections.ballot(e.electionId, pkgDigestAt(e, [0, 2]))
    expect(old).toMatchObject({ status: 'logged', superseded: true, counted: false })
    const excluded = await sdk.api.elections.ballot(e.electionId, pkgDigestAt(e, [1, 0]))
    expect(excluded).toMatchObject({ excluded: true, counted: false })
    expect(await sdk.api.elections.ballot(e.electionId, e.quarantined[0])).toMatchObject({ status: 'quarantined' })
    expect(await sdk.api.elections.ballot(e.electionId, e.rejected[0].pkgDigest)).toMatchObject({ status: 'rejected', rejectedBy: 1 })
    expect(await sdk.api.elections.ballot(e.electionId, 'ee'.repeat(32))).toMatchObject({ status: 'unknown' })
    expect((await sdk.api.elections.complaints(e.electionId)).complaints.map((c) => c.kind)).toEqual(['seed', 'malformed'])
    expect((await sdk.api.elections.exclusions(e.electionId)).exclusions).toEqual([{ pkgDigest: pkgDigestAt(e, [1, 0]) }])
    await expect(sdk.api.elections.get('00'.repeat(32))).rejects.toMatchObject({ apiCode: 4040 })
    await expect(sdk.api.elections.batch(e.electionId, 99)).rejects.toMatchObject({ apiCode: 4041 })

    const weights = mockElection(main, 'weights')
    const result = await new WardensSDK({ hubUrl: main.url }).api.elections.result(weights.electionId)
    expect(result.tally?.[0]).toBe('76861433640456465')
    expect(result.consistency).toBe('no_cross_check')
  })

  it('searches as the hub does: the election, then the ballot it knows', async () => {
    const api = new WardensSDK({ hubUrl: second.url }).api
    const e = mockElection(second, 'main')
    const digest = pkgDigestAt(e, [0, 0])
    const election = { type: 'election', electionId: e.electionId }
    expect(await api.search(e.electionId)).toEqual([election])
    expect(await api.search(`${e.electionId}/${digest}`)).toEqual([
      election,
      { type: 'ballot', electionId: e.electionId, pkgDigest: digest },
    ])
    expect(await api.search(`${e.electionId}/${'ee'.repeat(32)}`)).toEqual([election])
    expect(await api.search('00'.repeat(32))).toEqual([])
  })

  it('treats any other host as unreachable', async () => {
    await expect(new WardensSDK({ hubUrl: 'http://localhost:8799' }).api.info()).rejects.toBeInstanceOf(HubNetworkError)
  })
})
