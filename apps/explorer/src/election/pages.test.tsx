import { ChakraProvider } from '@chakra-ui/react'
import { render, screen } from '@testing-library/react'
import { WardensSDK } from '@vocdoni/wardens-sdk'
import { system } from '@vocdoni/wardens-ui'
import { beforeAll, describe, expect, it } from 'vitest'
import { memberStatus } from '~components/election/CommitteeTab'
import { WardenSeen } from '~components/warden/wardenStatus'
import { revotes, timelineSteps } from '~election/present'
import { hubParamOf } from '~hooks/useHubParam'
import { MOCK_HUBS, mockCodeParts, mockElection, mockParamsDigest, mockReceiptCode, pkgDigestAt } from '~mocks/fixtures'
import { installMockHubs } from '~mocks/install'
import { partLabel } from '~pages/WardenDetail'
import type { BallotDetail, WardenInfo } from '~types/api'
import { journeySteps } from '~verify/journey'

const [stock, verified] = MOCK_HUBS

describe('a link that names a hub', () => {
  const configured = ['http://localhost:8700', 'https://hub.example.org']
  it('is followed only to a configured hub', () => {
    expect(hubParamOf(null, configured)).toEqual({ refused: false })
    expect(hubParamOf('https://hub.example.org/', configured)).toEqual({ url: 'https://hub.example.org', refused: false })
    expect(hubParamOf('https://evil.example.org', configured)).toEqual({ refused: true })
    expect(hubParamOf('javascript:alert(1)', configured)).toEqual({ refused: true })
    expect(hubParamOf('', configured)).toEqual({ refused: true })
  })
})

describe('timeline', () => {
  it('orders the steps from the state alone on a hub that keeps no times', () => {
    const steps = timelineSteps({ state: 'ready', failure: null, end: '2026-12-16T12:00:00Z' })
    expect(steps.map((s) => s.status)).toEqual(['done', 'done', 'current', 'pending', 'pending'])
    expect(steps[2].title).toBe('Voting open')
    // Only the signed end of voting has a time.
    expect(steps.map((s) => s.at)).toEqual([undefined, undefined, '2026-12-16T12:00:00Z', undefined, undefined])
  })
  it('uses the hub’s times when it has them, and ends a failed election at its failure', () => {
    const timeline = [
      { step: 'created' as const, at: 1 },
      { step: 'ready' as const, at: 2 },
      { step: 'closing' as const, at: 3 },
      { step: 'tallying' as const, at: 4 },
      { step: 'failed' as const, at: 5 },
    ]
    const steps = timelineSteps({ state: 'failed', failure: 'inconsistent', end: '2026-12-16T12:00:00Z', timeline }, 'Partial sums disagree')
    expect(steps.map((s) => [s.id, s.status, s.at])).toEqual([
      ['created', 'done', 1],
      ['ready', 'done', 2],
      ['closing', 'done', 3],
      ['tallying', 'done', 4],
      ['failed', 'failed', 5],
    ])
    expect(String(steps[4].description)).toContain('Partial sums disagree')
  })
})

describe('participation and wardens', () => {
  it('revotes are ballots minus voters', () => {
    expect(revotes(9, 8)).toBe(1)
    expect(revotes(3, 3)).toBe(0)
  })

  const warden = (over: Partial<WardenInfo>): WardenInfo => ({ wardenId: 'a'.repeat(64), slhPk: 'b'.repeat(64), displayName: 'w', connected: false, ...over })
  const seen = (w: WardenInfo) => {
    const { unmount } = render(
      <ChakraProvider value={system}>
        <WardenSeen warden={w} />
      </ChakraProvider>
    )
    const text = screen.getByTestId('warden-seen').textContent
    unmount()
    return text
  }
  it('a disconnected warden’s time is "last recorded"; a hub without the times reads "not available"', () => {
    expect(seen(warden({ lastSeen: Date.now() - 3_600_000 }))).toMatch(/^last recorded 1 hour ago$/)
    expect(seen(warden({ connected: true, connectedSince: Date.now() - 120_000 }))).toMatch(/^connected since 2 minutes ago$/)
    expect(seen(warden({ lastSeen: null }))).toBe('not seen since the hub started')
    expect(seen(warden({}))).toBe('not available')
    expect(seen(warden({ connected: true }))).toBe('not available')
  })

  it('a warden’s part in an election, in words', () => {
    const facts = { sampled: 3, published: false, abstained: false, complaints: 0 }
    expect(memberStatus('finished', { ...facts, published: true })).toEqual({ status: 'good', label: 'Sum published' })
    expect(memberStatus('finished', { ...facts, abstained: true }).status).toBe('problem')
    expect(memberStatus('ready', { ...facts, signed: 3 }).label).toBe('Storing ballots')
    expect(memberStatus('ready', { ...facts, signed: 0 }).status).toBe('offline')
    expect(memberStatus('tallying', facts).status).toBe('waiting')
    expect(partLabel({ state: 'finished', published: true, abstained: false })).toBe('Published its sum')
    expect(partLabel({ state: 'tallying', published: false, abstained: true })).toBe('Abstained from the count')
    expect(partLabel({ state: 'ready', published: false, abstained: false })).toBe('Storing ballots')
  })
})

describe('a ballot’s journey', () => {
  const logged = (over: Partial<Extract<BallotDetail, { status: 'logged' }>>) =>
    ({ status: 'logged', batchNo: 2, position: 0, castAt: '2026-12-16T10:00:00Z', superseded: false, excluded: false, counted: true, ...over }) as BallotDetail
  const statuses = (b: BallotDetail, state = 'finished' as const) => journeySteps(b, 'e'.repeat(64), 'd'.repeat(64), state).map((s) => s.status)
  it('goes sent, logged in a batch, counted', () => {
    const steps = journeySteps(logged({}), 'e'.repeat(64), 'd'.repeat(64), 'finished')
    expect(steps.map((s) => s.title)).toEqual(['Sent', 'Logged in batch 2', 'Counted'])
    expect(steps.map((s) => s.status)).toEqual(['done', 'done', 'done'])
  })
  it('stops where the ballot stopped', () => {
    expect(statuses(logged({ superseded: true, counted: false }))).toEqual(['done', 'done', 'failed'])
    expect(statuses(logged({ excluded: true, counted: false }))).toEqual(['done', 'done', 'failed'])
    expect(statuses(logged({ counted: null }), 'ready' as never)).toEqual(['done', 'done', 'current'])
    expect(statuses({ status: 'quarantined' })).toEqual(['done', 'current', 'pending'])
    expect(statuses({ status: 'rejected', rejectedBy: 1, complaintProofDigest: null })).toEqual(['done', 'failed', 'pending'])
    expect(statuses({ status: 'unknown' })).toEqual(['failed', 'pending', 'pending'])
  })
})

describe('mock hubs of both schema versions, read through the SDK', () => {
  beforeAll(() => installMockHubs())

  it('a schema 17 hub serves titles, timelines, activity, counted ballots and warden pages', async () => {
    const { api } = new WardensSDK({ hubUrl: stock.url })
    const board = mockElection(stock, 'board')
    const list = await api.elections.list({ limit: 10 })
    expect(list.elections.find((e) => e.electionId === board.electionId)?.title).toBe('Board election 2026')
    expect(list.elections.find((e) => e.electionId === mockElection(stock, 'main').electionId)?.title).toBeNull()
    const detail = await api.elections.get(board.electionId)
    expect(detail.timeline?.map((s) => s.step)).toEqual(['created', 'ready', 'closing', 'tallying', 'finished'])
    expect((await api.elections.result(board.electionId)).countedCount).toBe(7)
    const activity = await api.elections.activity(board.electionId, { buckets: 12 })
    expect(activity?.counts.reduce((a, b) => a + b, 0)).toBe(detail.ballotCount)
    const [first] = (await api.wardens.list()).wardens
    expect(first).toMatchObject({ electionCount: stock.elections.length, connected: true })
    expect((await api.wardens.get(first.wardenId))?.displayName).toBe(first.displayName)
    expect((await api.elections.list({ warden: first.wardenId })).pagination.totalItems).toBe(stock.elections.length)
    expect(await api.elections.metadata(mockElection(stock, 'main').electionId)).toBeNull()
  })

  it('a schema 16 hub lacks them all, and the SDK answers null or leaves the field out', async () => {
    const { api } = new WardensSDK({ hubUrl: verified.url })
    const main = mockElection(verified, 'main')
    expect((await api.info()).hubSchemaVersion).toBe(16)
    const detail = await api.elections.get(main.electionId)
    expect(detail.title).toBeUndefined()
    expect(detail.timeline).toBeUndefined()
    expect((await api.elections.result(main.electionId)).countedCount).toBeUndefined()
    expect(await api.elections.metadata(main.electionId)).toBeNull()
    expect(await api.elections.activity(main.electionId)).toBeNull()
    const [first] = (await api.wardens.list()).wardens
    expect(first.electionCount).toBeUndefined()
    expect(first.lastSeen).toBeUndefined()
    expect(await api.wardens.get(first.wardenId)).toBeNull()
    await expect(api.elections.list({ warden: first.wardenId })).rejects.toMatchObject({ apiCode: 4001 })
  })

  it('a mock verification code holds its three digests', () => {
    const main = mockElection(verified, 'main')
    const code = mockReceiptCode(main, [2, 1])
    expect(code).toMatch(/^[A-Za-z0-9_-]{130}$/)
    expect(mockCodeParts(code)).toEqual({
      electionId: main.electionId,
      pkgDigest: pkgDigestAt(main, [2, 1]),
      paramsDigest: mockParamsDigest(main),
    })
    expect(mockCodeParts(code.slice(1))).toBeUndefined()
  })
})
