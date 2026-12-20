import { ChakraProvider } from '@chakra-ui/react'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { WardensSDK } from '@vocdoni/wardens-sdk'
import { system } from '@vocdoni/wardens-ui'
import { beforeAll, describe, expect, it } from 'vitest'
import { memberStatus } from '~components/election/CommitteeTab'
import { VoteJourney } from '~components/verify/VoteJourney'
import { ONLINE_MEANS, WardenConnection, WardenSeen } from '~components/warden/wardenStatus'
import { ballotsHelp, electionTell, revotes, sameTitleIds, timelineSteps } from '~election/present'
import { hubParamOf } from '~hooks/useHubParam'
import { MOCK_HUBS, mockCodeParts, mockElection, mockParamsDigest, mockReceiptCode, pkgDigestAt } from '~mocks/fixtures'
import { installMockHubs } from '~mocks/install'
import { partLabel } from '~pages/WardenDetail'
import type { BallotDetail, WardenInfo } from '~types/api'
import { journeySteps, REPLACED_ADVICE, REPLACED_ORGANIZER } from '~verify/journey'

const [mainHub, second] = MOCK_HUBS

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
    expect(seen(warden({ connected: true, connectedSince: Date.now() - 120_000 }))).toMatch(/^online since 2 minutes ago$/)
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
    expect(partLabel({ state: 'finished', published: true, abstained: false })).toBe('Published its piece of the result')
    expect(partLabel({ state: 'tallying', published: false, abstained: true })).toBe('Abstained from the count')
    expect(partLabel({ state: 'ready', published: false, abstained: false })).toBe('Storing ballots')
  })
})

describe('telling elections apart', () => {
  const a = { electionId: '00ef081d'.padEnd(64, '0'), start: '2026-12-18T00:33:44Z', title: 'Neighbourhood budget 2027' }
  const b = { electionId: '4d349627'.padEnd(64, '0'), start: '2026-12-18T00:30:36Z', title: ' neighbourhood budget 2027' }
  it('dates every election and gives its short id', () => {
    const now = Date.parse('2026-12-18T01:00:00Z')
    expect(electionTell(a, now).text).toBe('Voting started 18 Dec 2026, 00:33 UTC · id 00ef081d')
    expect(electionTell(b, now).text).not.toBe(electionTell(a, now).text)
    expect(electionTell(a, Date.parse('2026-12-17T00:00:00Z')).when).toBe('Voting starts 18 Dec 2026, 00:33 UTC')
    // The hub's creation time, where an election's own page has it.
    const created = { ...a, timeline: [{ step: 'created', at: Date.parse('2026-12-18T00:31:00Z') }] }
    expect(electionTell(created, now).when).toBe('Created 18 Dec 2026, 00:31 UTC')
  })
  it('flags the elections of a list that share a title, and no other', () => {
    const c = { electionId: 'c'.repeat(64), title: 'Board election' }
    const untitled = [{ electionId: 'd'.repeat(64), title: null }, { electionId: 'e'.repeat(64), title: null }]
    expect([...sameTitleIds([a, c, b, ...untitled])].sort()).toEqual([a.electionId, b.electionId].sort())
  })
  it('says why there are more ballots than people who voted', () => {
    expect(ballotsHelp(14, 12)).toBe('12 people voted. 2 earlier ballots were replaced when the voter voted again: only the latest one counts')
    expect(ballotsHelp(2, 1)).toMatch(/^1 person voted\. 1 earlier ballot was replaced/)
    expect(ballotsHelp(6, 6)).toBe('One per person who voted: nobody voted again')
    expect(ballotsHelp(0, 0)).toBe('No ballot has arrived yet')
  })
})

describe('a warden’s status', () => {
  it('reads "online now", which is said not to be a mark for its work', () => {
    render(
      <ChakraProvider value={system}>
        <WardenConnection connected />
      </ChakraProvider>
    )
    expect(screen.getByTestId('warden-connection').textContent).toBe('Online now')
    expect(ONLINE_MEANS).toMatch(/does not show that the warden did its work correctly/)
  })
})

describe('a ballot’s journey', () => {
  const logged = (over: Partial<Extract<BallotDetail, { status: 'logged' }>>) =>
    ({ status: 'logged', batchNo: 2, position: 0, castAt: '2026-12-16T10:00:00Z', superseded: false, excluded: false, counted: true, ...over }) as BallotDetail
  const statuses = (b: BallotDetail, state = 'finished' as const) => journeySteps(b, 'e'.repeat(64), 'd'.repeat(64), state).map((s) => s.status)
  it('goes sent, logged in a batch, counted', () => {
    const steps = journeySteps(logged({}), 'e'.repeat(64), 'd'.repeat(64), 'finished')
    expect(steps.map((s) => s.title)).toEqual(['Sent', 'Stored by the wardens and logged', 'Counted'])
    expect(steps.map((s) => s.status)).toEqual(['done', 'done', 'done'])
  })
  it('stops where the ballot stopped', () => {
    // The voter's own later ballot is no fault: its own state, never "failed".
    expect(statuses(logged({ superseded: true, counted: false }))).toEqual(['done', 'done', 'replaced'])
    expect(statuses(logged({ excluded: true, counted: false }))).toEqual(['done', 'done', 'failed'])
    expect(statuses(logged({ counted: null }), 'ready' as never)).toEqual(['done', 'done', 'current'])
    expect(statuses({ status: 'quarantined' })).toEqual(['done', 'current', 'pending'])
    expect(statuses({ status: 'rejected', rejectedBy: 1, complaintProofDigest: null })).toEqual(['done', 'failed', 'pending'])
    expect(statuses({ status: 'unknown' })).toEqual(['failed', 'pending', 'pending'])
  })
  it('a replaced ballot is worded calmly, with what it means and what to do', () => {
    const steps = journeySteps(logged({ superseded: true, counted: false }), 'e'.repeat(64), 'd'.repeat(64), 'finished')
    expect(steps[2].title).toBe('Replaced by a newer vote from the same voter')
    render(
      <ChakraProvider value={system}>
        <MemoryRouter>
          <VoteJourney steps={steps} />
        </MemoryRouter>
      </ChakraProvider>
    )
    const journey = screen.getByTestId('vote-journey')
    expect(journey.textContent).not.toMatch(/fail|reject/i)
    expect(screen.getByTestId('replaced-advice').textContent).toBe(REPLACED_ADVICE)
    expect(REPLACED_ADVICE).toBe('Nothing to do if you voted again: only the latest ballot counts.')
    expect(REPLACED_ORGANIZER).toBe('Only if you did not change your vote yourself, let the organizer know.')
    expect(journey.textContent?.endsWith(REPLACED_ORGANIZER)).toBe(true)
    // The batch is named in the explanation, behind its glossary term, not in the step's title.
    expect(journey.textContent).toContain('in batch 2')
  })
})

describe('mock hubs of both schema versions, read through the SDK', () => {
  beforeAll(() => installMockHubs())

  it('a schema 17 hub serves titles, timelines, activity, counted ballots and warden pages', async () => {
    const { api } = new WardensSDK({ hubUrl: mainHub.url })
    const board = mockElection(mainHub, 'board')
    const list = await api.elections.list({ limit: 10 })
    expect(list.elections.find((e) => e.electionId === board.electionId)?.title).toBe('Board chair 2026')
    expect(list.elections.find((e) => e.electionId === mockElection(mainHub, 'main').electionId)?.title).toBeNull()
    const detail = await api.elections.get(board.electionId)
    expect(detail.timeline?.map((s) => s.step)).toEqual(['created', 'ready', 'closing', 'tallying', 'finished'])
    expect((await api.elections.result(board.electionId)).countedCount).toBe(7)
    const activity = await api.elections.activity(board.electionId, { buckets: 12 })
    expect(activity?.counts.reduce((a, b) => a + b, 0)).toBe(detail.ballotCount)
    const [first] = (await api.wardens.list()).wardens
    expect(first).toMatchObject({ electionCount: mainHub.elections.length, connected: true })
    expect((await api.wardens.get(first.wardenId))?.displayName).toBe(first.displayName)
    expect((await api.elections.list({ warden: first.wardenId })).pagination.totalItems).toBe(mainHub.elections.length)
    expect(await api.elections.metadata(mockElection(mainHub, 'main').electionId)).toBeNull()
  })

  it('a schema 16 hub lacks them all, and the SDK answers null or leaves the field out', async () => {
    const { api } = new WardensSDK({ hubUrl: second.url })
    const main = mockElection(second, 'main')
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
    const main = mockElection(second, 'main')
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
