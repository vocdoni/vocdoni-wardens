import { HubNetworkError, WardensSDK, stateCount, ELECTION_STATES } from '@vocdoni/wardens-sdk'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import path from 'node:path'
import { beforeAll, describe, expect, it } from 'vitest'
import { MOCK_HUBS, mockElection, mockPolicyElection, pkgDigestAt } from '~mocks/fixtures'
import { answerMockHub } from '~mocks/hub'
import { installMockHubs } from '~mocks/install'

const [stock, verified] = MOCK_HUBS

describe('mock hubs, read through the SDK', () => {
  beforeAll(() => installMockHubs())

  it('covers every election state on each hub, and pages the list', async () => {
    const sdk = new WardensSDK({ hubUrl: stock.url })
    const info = await sdk.api.info()
    expect(info).toMatchObject({ protocolVersion: WardensSDK.protocol.protocol, envelopeVersion: WardensSDK.protocol.envelope })
    expect(ELECTION_STATES.every((state) => stateCount(info, state) > 0)).toBe(true)
    const first = await sdk.api.elections.list()
    expect(first.pagination).toMatchObject({ totalItems: 25, lastPage: 1, nextPage: 1, previousPage: null })
    expect(first.elections).toHaveLength(20)
    await expect(sdk.api.elections.list({ page: 2 })).rejects.toMatchObject({ apiCode: 4043, status: 404 })

    const verifiedInfo = await new WardensSDK({ hubUrl: verified.url }).api.info()
    expect(verifiedInfo.verified).toBe(true)
    expect(ELECTION_STATES.every((state) => stateCount(verifiedInfo, state) > 0)).toBe(true)
  })

  it('serves a verified election’s policy file, and none for a stock one or one that lost it', () => {
    const policyOf = (hub: typeof stock, key: string) =>
      answerMockHub(hub, `/v1/elections/${mockElection(hub, key).electionId}/policy`, new URLSearchParams())
    const main = mockElection(verified, 'main')
    const served = policyOf(verified, 'main')
    expect(served?.status).toBe(200)
    expect(mockPolicyElection(served?.bytes as Uint8Array)).toBe(main)
    // The lanes pack more fields than there are lanes: the result page has something to decode.
    expect(main.fieldTally?.length).toBe(main.policy?.mode.numFields)
    expect(main.tally?.length).toBe(main.policy?.packing.lanes)
    expect(main.numFields).toBe(main.policy?.packing.lanes)
    expect(policyOf(verified, 'many-proofs')?.status).toBe(404)
    expect(policyOf(stock, 'main')?.status).toBe(404)
  })

  it('serves superseded, excluded and counted ballots, complaints and an exact u64', async () => {
    const sdk = new WardensSDK({ hubUrl: verified.url })
    const main = mockElection(verified, 'main')
    const old = await sdk.api.elections.ballot(main.electionId, pkgDigestAt(main, [0, 2]))
    expect(old).toMatchObject({ status: 'logged', superseded: true, counted: false })
    const excluded = await sdk.api.elections.ballot(main.electionId, pkgDigestAt(main, [1, 0]))
    expect(excluded).toMatchObject({ excluded: true, counted: false })
    expect(await sdk.api.elections.ballot(main.electionId, main.quarantined[0])).toMatchObject({ status: 'quarantined' })
    expect(await sdk.api.elections.ballot(main.electionId, main.rejected[0].pkgDigest)).toMatchObject({ status: 'rejected', rejectedBy: 1 })
    expect(await sdk.api.elections.ballot(main.electionId, 'ee'.repeat(32))).toMatchObject({ status: 'unknown' })
    expect((await sdk.api.elections.complaints(main.electionId)).complaints.map((c) => c.kind)).toEqual(['seed', 'malformed'])
    expect((await sdk.api.elections.exclusions(main.electionId)).exclusions).toEqual([{ pkgDigest: pkgDigestAt(main, [1, 0]) }])
    await expect(sdk.api.elections.get('00'.repeat(32))).rejects.toMatchObject({ apiCode: 4040 })
    await expect(sdk.api.elections.batch(main.electionId, 99)).rejects.toMatchObject({ apiCode: 4041 })

    const weights = mockElection(stock, 'weights')
    const result = await new WardensSDK({ hubUrl: stock.url }).api.elections.result(weights.electionId)
    expect(result.tally?.[0]).toBe('76861433640456465')
    expect(result.consistency).toBe('no_cross_check')
  })

  it('searches as the hub does: the election, then the ballot it knows', async () => {
    const api = new WardensSDK({ hubUrl: verified.url }).api
    const main = mockElection(verified, 'main')
    const digest = pkgDigestAt(main, [0, 0])
    const election = { type: 'election', electionId: main.electionId }
    expect(await api.search(main.electionId)).toEqual([election])
    expect(await api.search(`${main.electionId}/${digest}`)).toEqual([
      election,
      { type: 'ballot', electionId: main.electionId, pkgDigest: digest },
    ])
    expect(await api.search(`${main.electionId}/${'ee'.repeat(32)}`)).toEqual([election])
    expect(await api.search('00'.repeat(32))).toEqual([])
  })

  it('treats any other host as unreachable', async () => {
    await expect(new WardensSDK({ hubUrl: 'http://localhost:8799' }).api.info()).rejects.toBeInstanceOf(HubNetworkError)
  })
})

describe('docker/entrypoint.sh', () => {
  const run = (env: Record<string, string>) => {
    const root = mkdtempSync(path.join(tmpdir(), 'wx-entrypoint-'))
    execFileSync('sh', [path.resolve(__dirname, '../../docker/entrypoint.sh')], { env: { PATH: process.env.PATH ?? '', NGINX_HTML_ROOT: root, ...env } })
    const script = readFileSync(path.join(root, 'runtime-config.js'), 'utf8')
    const target: { __RUNTIME_CONFIG__?: Record<string, string>; hacked?: boolean } = {}
    new Function('window', script)(target)
    return { script, config: target.__RUNTIME_CONFIG__, hacked: target.hacked }
  }

  it('writes the hub settings as JSON', () => {
    const hubs = 'Stock hub=http://localhost:8700|http://localhost:8080/trusted-stock.txt,Verified hub=http://localhost:8701'
    const { script, config } = run({ EXPLORER_HUB_URL: 'http://localhost:8700', EXPLORER_HUBS: hubs })
    expect(config).toEqual({ HUB_URL: 'http://localhost:8700', HUBS: hubs })
    expect(script).toBe(`window.__RUNTIME_CONFIG__ = ${JSON.stringify({ HUB_URL: 'http://localhost:8700', HUBS: hubs })}\n`)
    expect(run({}).config).toEqual({ HUB_URL: '', HUBS: '' })
  })

  it('keeps hostile values as data', () => {
    const evil = `x"};window.hacked=true;//\\' </script><script>window.hacked=true</script>\n\`\${1}\``
    const { script, config, hacked } = run({ EXPLORER_HUB_URL: evil, EXPLORER_HUBS: `"=${evil}` })
    expect(hacked).toBeUndefined()
    expect(config?.HUB_URL).toBe(evil.replace('\n', ''))
    expect(script).not.toContain('</script>')
    expect(script.trim().split('\n')).toHaveLength(1)
  })
})
