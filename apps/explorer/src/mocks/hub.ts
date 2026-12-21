/** The mock hub's `/explorer/v1` routes over the fixtures, with the real API's errors and paging. */
import {
  ballotAt,
  ballotCount,
  batchCount,
  batchSize,
  exclusionsKnown,
  findBallot,
  logHeadAt,
  mockHex,
  mockMetadataBytes,
  mockPolicyBytes,
  mockTrustedList,
  paramsHexOf,
  otherParamsHexOf,
  pkgDigestAt,
  voterCount,
  countedCount,
  type Coord,
  type MockElection,
  type MockHub,
} from '~mocks/fixtures'
import type {
  BallotDetail,
  BallotSummary,
  BatchDetail,
  BatchSummary,
  ComplaintSummary,
  ElectionDetail,
  ElectionSummary,
  Exclusion,
  HubInfo,
  ResultDetail,
  SearchHit,
  WardenInfo,
} from '~types/api'
import type { TimelineStep as ApiTimelineStep } from '@vocdoni/wardens-sdk'

export interface MockAnswer {
  status: number
  body: unknown
  /** Plain text instead of JSON (the trusted list). */
  text?: string
  /** Bytes instead of JSON (a `/v1` route). */
  bytes?: Uint8Array
}

const ok = <T>(body: T): MockAnswer => ({ status: 200, body })
const fail = (status: number, code: number, error: string): MockAnswer => ({ status, body: { error, code } })
const ID = /^(0x)?[0-9a-fA-F]{64}$/
const NUMBER = /^(0|[1-9][0-9]*)$/

class Refusal extends Error {
  constructor(readonly answer: MockAnswer) {
    super('refused')
  }
}

const idOf = (raw: string) => {
  if (!ID.test(raw)) throw new Refusal(fail(400, 4002, 'malformed hex'))
  return raw.replace(/^0x/i, '').toLowerCase()
}

const query = (params: URLSearchParams, allowed: string[]) => {
  const seen = new Set<string>()
  for (const [key, value] of params) {
    if (!allowed.includes(key)) throw new Refusal(fail(400, 4001, `unknown parameter: ${key}`))
    if (seen.has(key) || value === '') throw new Refusal(fail(400, 4000, `bad parameter: ${key}`))
    seen.add(key)
  }
  const int = (key: string, fallback: number, min: number, max: number) => {
    const raw = params.get(key)
    if (raw === null) return fallback
    if (!NUMBER.test(raw) || Number(raw) < min || Number(raw) > max) {
      throw new Refusal(fail(400, 4000, `bad parameter: ${key}`))
    }
    return Number(raw)
  }
  return { page: int('page', 0, 0, 0xffffffff), limit: int('limit', 20, 1, 100) }
}

/** One page of `total` items made by `item(i)`, or 404 code 4043 past the last page. */
const paged = <T>(name: string, total: number, page: number, limit: number, item: (i: number) => T): MockAnswer => {
  const lastPage = total === 0 ? 0 : Math.ceil(total / limit) - 1
  if (page > lastPage) return fail(404, 4043, 'page not found')
  const first = page * limit
  const items = Array.from({ length: Math.min(limit, total - first) }, (_, i) => item(first + i))
  return ok({
    [name]: items,
    pagination: {
      totalItems: total,
      previousPage: page > 0 ? page - 1 : null,
      currentPage: page,
      nextPage: page < lastPage ? page + 1 : null,
      lastPage,
    },
  })
}

const MINUTE = 60_000
// The hub's clock: created before voting opens, each later step when the state was reached.
const timelineOf = (e: MockElection): ApiTimelineStep[] => {
  const start = Date.parse(e.start)
  const end = Date.parse(e.end)
  const steps: ApiTimelineStep[] = [{ step: 'created', at: start - 20 * MINUTE }]
  if (e.failure === 'ceremony_timeout') return [...steps, { step: 'failed', at: start - 5 * MINUTE }]
  if (e.state === 'key_ceremony') return steps
  steps.push({ step: 'ready', at: start - 15 * MINUTE })
  if (e.state === 'ready') return steps
  steps.push({ step: 'closing', at: end })
  if (e.state === 'closing') return steps
  steps.push({ step: 'tallying', at: end + MINUTE })
  if (e.state === 'tallying') return steps
  return [...steps, { step: e.state === 'failed' ? 'failed' : 'finished', at: end + 2 * MINUTE }]
}
const activityOf = (e: MockElection, buckets: number) => {
  const from = Date.parse(e.start) / 1000
  const to = Date.parse(e.end) / 1000
  const bucketSeconds = Math.max(1, Math.ceil((to - from) / buckets))
  const counts = Array.from({ length: buckets }, () => 0)
  if (ballotCount(e) <= 10_000) {
    for (let b = 0; b < batchCount(e); b++) {
      for (let p = 0; p < batchSize(e, b); p++) {
        const i = Math.floor((Date.parse(ballotAt(e, [b, p]).castAt) / 1000 - from) / bucketSeconds)
        if (i >= 0 && i < buckets) counts[i] += 1
      }
    }
  }
  return { from, to, bucketSeconds, counts }
}
const wardenOf = (hub: MockHub, i: number): WardenInfo => {
  const w = hub.wardens[i]
  if (hub.schema === 16) return w
  const seen = Date.UTC(2026, 11, 16, 12, 0, 0) - (i + 1) * 3_600_000
  return { ...w, electionCount: hub.elections.length, connectedSince: w.connected ? seen : null, lastSeen: seen + 1_800_000 }
}
const summaryOf = (hub: MockHub, e: MockElection): ElectionSummary => ({
  ...(hub.schema === 17 ? { title: e.metadata?.doc.title ?? null } : {}),
  electionId: e.electionId,
  state: e.state,
  start: e.start,
  end: e.end,
  nu: e.nu,
  theta: e.theta,
  quorumQ: e.quorumQ,
  numFields: e.numFields,
  maxValue: e.maxValue,
  eligibility: e.eligibility,
  organizerPk: mockHex(`${hub.url}/organizer`).repeat(4),
  batchCount: batchCount(e),
  ballotCount: ballotCount(e),
  voterCount: voterCount(e),
})

const detailOf = (hub: MockHub, e: MockElection): ElectionDetail => {
  const summary = summaryOf(hub, e)
  const keyed = e.state !== 'key_ceremony' && e.failure !== 'ceremony_timeout'
  return {
    ...summary,
    params: {
      version: 2,
      electionId: e.electionId,
      organizerNonce: mockHex(`${e.key}/nonce`),
      nu: e.nu,
      theta: e.theta,
      quorumQ: e.quorumQ,
      numFields: e.numFields,
      maxValue: e.maxValue,
      start: e.start,
      end: e.end,
      flags: 1,
      organizerPk: summary.organizerPk,
      eligibility:
        e.eligibility === 'census'
          ? { type: 'census', root: mockHex(`${e.key}/census`), size: e.censusSize ?? Math.max(voterCount(e), 8) }
          : { type: 'csp', cspPk: mockHex(`${e.key}/csp`).repeat(2), maxVoters: 1000 },
      ballotRules: mockHex(`${e.key}/rules`),
      committee: hub.wardens.map((w) => w.wardenId),
    },
    paramsHex: e.servesOtherParams ? otherParamsHexOf(e) : paramsHexOf(e),
    failure: e.failure,
    committee: hub.wardens.map((w, i) => ({ index: i + 1, wardenId: w.wardenId, displayName: w.displayName })),
    keySetDigest: keyed ? mockHex(`${e.key}/keyset`) : null,
    logHead: batchCount(e) > 0 ? logHeadAt(e, batchCount(e) - 1) : null,
    manifestHead: e.state === 'finished' || e.failure === 'inconsistent' ? mockHex(`${e.key}/manifest`) : null,
    quarantinedCount: e.quarantined.length,
    queuedCount: 0,
    oldestQueuedAgeMs: null,
    excludedCount: exclusionsKnown(e) ? e.excluded.length : null,
    complaintCount: e.complaints.length,
    ...(hub.schema === 17 ? { timeline: timelineOf(e) } : {}),
    // As a hub of this protocol reports it; the older hub has neither this nor a proofs root.
    ...(hub.schema === 17 ? { proofSuite: e.policy === null ? null : e.legacyFreeze ? { suite: 'b6c5', legacy: true } : { suite: 'b6c6', legacy: false } } : {}),
  }
}

const batchOf = (e: MockElection, batchNo: number): BatchSummary => ({
  batchNo,
  prevHead: batchNo === 0 ? '00'.repeat(32) : logHeadAt(e, batchNo - 1),
  dB: mockHex(`${e.key}/db/${batchNo}`),
  k: batchSize(e, batchNo),
  logHead: logHeadAt(e, batchNo),
  signerCount: batchNo % 2 === 0 ? e.nu : e.quorumQ,
})

// The answer does not repeat the digest asked for, and only a logged package has a header.
const ballotOf = (hub: MockHub, e: MockElection, pkgDigest: string): BallotDetail => {
  const coord = findBallot(e, pkgDigest)
  if (coord) {
    const b = ballotAt(e, coord)
    return {
      status: 'logged',
      batchNo: coord[0],
      position: coord[1],
      voterId: b.voterId,
      castAt: b.castAt,
      sizeBytes: b.sizeBytes,
      version: 8,
      nonce: mockHex(`${pkgDigest}/nonce`),
      weight: '1',
      cds: hub.wardens.map((w) => mockHex(`${pkgDigest}/cd/${w.wardenId}`)),
      superseded: b.superseded,
      excluded: b.excluded,
      counted: b.counted,
    }
  }
  if (e.quarantined.includes(pkgDigest)) return { status: 'quarantined' }
  const rejected = e.rejected.find((r) => r.pkgDigest === pkgDigest)
  if (rejected) {
    return {
      status: 'rejected',
      rejectedBy: rejected.rejectedBy,
      complaintProofDigest: mockHex(`${pkgDigest}/proof`),
    }
  }
  return { status: 'unknown' }
}

const resultOf = (hub: MockHub, e: MockElection): ResultDetail => ({
  ...(hub.schema === 17 ? { countedCount: e.state === 'finished' ? (e.servedCountedCount ?? countedCount(e)) : null } : {}),
  state: e.state,
  failure: e.failure,
  tally: e.tally,
  consistency: e.consistency,
  partials: e.partials.map((p) => ({ ...p, countedSetDigest: mockHex(`${e.key}/counted`) })),
  abstains: e.abstains.map((index) => ({ index })),
  excludedCount: exclusionsKnown(e) ? e.excluded.length : null,
  exclusionDigest: e.state === 'finished' || e.state === 'tallying' ? mockHex(`${e.key}/exclusions`) : null,
  freeze: e.freeze && {
    countedSetDigest: mockHex(`${e.key}/counted`),
    sumsDigest: mockHex(`${e.key}/sums`),
    readyIndices: e.freeze.ready,
    ackIndices: e.freeze.acks,
    certified: e.freeze.acks.length === e.nu,
    ...(hub.schema === 17 ? { proofsRoot: e.legacyFreeze ? null : mockHex(`${e.key}/proofs-root`) } : {}),
  },
})

const electionRoutes = (hub: MockHub, e: MockElection, rest: string[], params: URLSearchParams): MockAnswer => {
  const [section, arg, sub] = rest
  if (!section) return query(params, []) && ok(detailOf(hub, e))

  if (section === 'batches') {
    if (arg === undefined) {
      const { page, limit } = query(params, ['page', 'limit'])
      return paged('batches', batchCount(e), page, limit, (i) => batchOf(e, i))
    }
    if (!NUMBER.test(arg)) return fail(400, 4000, 'bad parameter: batchNo')
    const batchNo = Number(arg)
    if (batchNo >= batchCount(e)) return fail(404, 4041, 'batch not found')
    if (sub === undefined) {
      const batch = batchOf(e, batchNo)
      return ok<BatchDetail>({ ...batch, signerIndices: Array.from({ length: batch.signerCount }, (_, i) => i + 1) })
    }
    if (sub === 'ballots' && rest.length === 3) {
      const { page, limit } = query(params, ['page', 'limit'])
      return paged<BallotSummary>('ballots', batchSize(e, batchNo), page, limit, (i) => ballotAt(e, [batchNo, i]))
    }
  }
  if (section === 'ballots' && arg !== undefined && rest.length === 2) return ok(ballotOf(hub, e, idOf(arg)))
  if (section === 'result' && rest.length === 1) return ok(resultOf(hub, e))
  if (hub.schema === 17 && section === 'metadata' && rest.length === 1) {
    return e.metadata ? { status: 200, body: null, bytes: mockMetadataBytes(e) } : fail(404, 4046, 'metadata not found')
  }
  if (hub.schema === 17 && section === 'activity' && rest.length === 1) {
    query(params, ['buckets'])
    return ok(activityOf(e, Number(params.get('buckets') ?? 48)))
  }
  if (section === 'exclusions' && rest.length === 1) {
    const { page, limit } = query(params, ['page', 'limit'])
    const total = exclusionsKnown(e) ? e.excluded.length : 0
    return paged<Exclusion>('exclusions', total, page, limit, (i) => ({ pkgDigest: pkgDigestAt(e, e.excluded[i]) }))
  }
  if (section === 'complaints' && rest.length === 1) {
    const { page, limit } = query(params, ['page', 'limit'])
    return paged<ComplaintSummary>('complaints', e.complaints.length, page, limit, (i) => {
      const c = e.complaints[i]
      const pkgDigest = pkgDigestAt(e, c.at as Coord)
      return { index: c.index, pkgDigest, proofDigest: mockHex(`${pkgDigest}/proof`), kind: c.kind, packageStatus: c.packageStatus }
    })
  }
  return fail(404, 4044, 'route not found')
}

const route = (hub: MockHub, segments: string[], params: URLSearchParams): MockAnswer => {
  const [head, ...rest] = segments

  if (head === 'info' && rest.length === 0) {
    const count = (state: string) => hub.elections.filter((e) => e.state === state).length
    const elections = {
      keyCeremony: count('key_ceremony'),
      ready: count('ready'),
      closing: count('closing'),
      tallying: count('tallying'),
      finished: count('finished'),
      failed: count('failed'),
    }
    return ok<HubInfo>({
      protocolVersion: 14,
      envelopeVersion: 2,
      hubSchemaVersion: hub.schema,
      wardens: hub.wardens.length,
      wardensConnected: hub.wardens.filter((w) => w.connected).length,
      elections,
    })
  }

  if (head === 'elections') {
    if (rest.length === 0) {
      const { page, limit } = query(params, ['page', 'limit', 'state', 'organizer', ...(hub.schema === 17 ? ['warden'] : [])])
      const warden = params.get('warden')
      if (warden !== null && !hub.wardens.some((w) => w.wardenId === idOf(warden))) {
        return paged('elections', 0, page, limit, () => undefined)
      }
      const state = params.get('state')
      if (state !== null && !['key_ceremony', 'ready', 'closing', 'tallying', 'finished', 'failed'].includes(state)) {
        return fail(400, 4000, 'bad parameter: state')
      }
      const list = hub.elections.filter((e) => state === null || e.state === state)
      return paged('elections', list.length, page, limit, (i) => summaryOf(hub, list[i]))
    }
    const electionId = idOf(rest[0])
    const found = hub.elections.find((e) => e.electionId === electionId)
    if (!found) return fail(404, 4040, 'election not found')
    return electionRoutes(hub, found, rest.slice(1), params)
  }

  if (head === 'wardens' && rest.length === 0) {
    const { page, limit } = query(params, ['page', 'limit'])
    return paged<WardenInfo>('wardens', hub.wardens.length, page, limit, (i) => wardenOf(hub, i))
  }
  if (head === 'wardens' && rest.length === 1 && hub.schema === 17) {
    const i = hub.wardens.findIndex((w) => w.wardenId === idOf(rest[0]))
    return i < 0 ? fail(404, 4045, 'warden not found') : ok(wardenOf(hub, i))
  }

  if (head === 'search' && rest.length === 0) {
    query(params, ['q'])
    const parts = (params.get('q') ?? '').split('/')
    if (parts.length > 2 || !parts.every((p) => ID.test(p))) return fail(400, 4000, 'bad parameter: q')
    const [electionId, pkgDigest] = parts.map(idOf)
    const found = hub.elections.find((e) => e.electionId === electionId)
    if (!found) return ok<{ hits: SearchHit[] }>({ hits: [] })
    // As the hub: the election, then the package when the election knows it.
    const hits: SearchHit[] = [{ type: 'election', electionId }]
    if (pkgDigest !== undefined && ballotOf(hub, found, pkgDigest).status !== 'unknown') {
      hits.push({ type: 'ballot', electionId, pkgDigest })
    }
    return ok<{ hits: SearchHit[] }>({ hits })
  }

  return fail(404, 4044, 'route not found')
}

/** Answers a GET of `path` (with its query) on a mock hub, or `undefined` for a path it does not serve. */
export const answerMockHub = (hub: MockHub, path: string, params: URLSearchParams): MockAnswer | undefined => {
  if (path === '/mock/trusted.txt') return { status: 200, body: null, text: mockTrustedList(hub) }
  // The one `/v1` route the explorer reads itself: an election's ballot policy.
  const policy = /^\/v1\/elections\/([0-9a-f]{64})\/policy$/.exec(path)
  if (policy) {
    const found = hub.elections.find((e) => e.electionId === policy[1] && e.policy !== null)
    return found ? { status: 200, body: null, bytes: mockPolicyBytes(found) } : { status: 404, body: null, text: 'not found' }
  }
  // What a verification code is resolved against: the mock runtime reads the id, never these bytes.
  const info = /^\/v1\/elections\/([0-9a-f]{64})$/.exec(path)
  if (info) {
    return hub.elections.some((e) => e.electionId === info[1])
      ? { status: 200, body: null, bytes: new TextEncoder().encode(info[1]) }
      : { status: 404, body: null, text: 'not found' }
  }
  if (!path.startsWith('/explorer/v1/')) return undefined
  try {
    return route(hub, path.slice('/explorer/v1/'.length).split('/'), params)
  } catch (err) {
    if (err instanceof Refusal) return err.answer
    return fail(500, 5000, 'internal error')
  }
}
