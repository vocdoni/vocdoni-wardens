/**
 * Fixtures of two hubs for development and tests without a network. Every election is verified:
 * it has a ballot policy, and its tally is in packed lanes. Every id is derived from a label, so
 * the data is the same on every run.
 */
import { sha256Hex } from '~mocks/sha256'
import type { ElectionState } from '~types/api'

export const MAIN_HUB = 'http://localhost:8700'
export const SECOND_HUB = 'http://localhost:8701'

export const mockHex = (label: string) => sha256Hex(`wardens-explorer-mock/${label}`)

export type Coord = readonly [batchNo: number, position: number]

/** What the mock verifier answers for an election, whatever its state says. */
export type MockVerifierOutcome = 'refuted' | 'incomplete' | 'trap'

/** An election's ballot mode, as the policy carries it (u64 values as decimal strings). */
export interface MockMode {
  numFields: number
  minValue: string
  maxValue: string
  uniqueValues: boolean
  costExponent: number
  maxValueSum: string
  minValueSum: string
  costFromWeight: boolean
  weighted: boolean
}

/** An election's policy as the mock's `policy_view` describes it. */
export interface MockPolicy {
  maxWeight: string
  mode: MockMode
  packing: { bits: number; slots: number; lanes: number }
}

/** A ballot layout of a description (SPEC.md "Election metadata"). */
export type MockLayout =
  | { type: 'single'; options: { title: string; description: string }[]; blank?: boolean }
  | { type: 'multiple'; options: { title: string; description: string }[]; min: number; max: number }
  | { type: 'ranked'; options: { title: string; description: string }[] }
  | { type: 'yesno'; statements: { title: string; description: string }[] }

export interface MockElection {
  key: string
  electionId: string
  state: ElectionState
  failure: 'ceremony_timeout' | 'tally_timeout' | 'inconsistent' | null
  eligibility: 'census' | 'csp'
  nu: number
  theta: number
  quorumQ: number
  /** The packed lanes and the lane maximum: the signed params' `numFields` and `maxValue`. */
  numFields: number
  maxValue: string
  /** Served at `/v1/elections/{id}/policy`; `null`: an election whose hub lost it. */
  policy: MockPolicy | null
  /** What `tally` (the lanes) decodes to with `policy`; `null`: the lanes are the fields (one field a lane). */
  fieldTally: string[] | null
  start: string
  end: string
  /** Packages per batch; `uniform` describes elections too large to list. */
  batches: number[] | { count: number; k: number }
  /** A voter's older ballot and the newer one that supersedes it. */
  revotes: { old: Coord; new: Coord }[]
  excluded: Coord[]
  complaints: { index: number; at: Coord; kind: 'seed' | 'malformed'; packageStatus: 'excluded' | 'logged' }[]
  quarantined: string[]
  rejected: { pkgDigest: string; rejectedBy: number }[]
  tally: string[] | null
  consistency: 'consistent' | 'no_cross_check' | null
  partials: { index: number; sums: string[] }[]
  abstains: number[]
  freeze: { ready: number[]; acks: number[] } | null
  verifierOutcome?: MockVerifierOutcome
  /** The description the hub stores. `tampered`: it is not the one the election id binds. */
  metadata?: { doc: MockMetadata; tampered?: boolean }
  /** Census size, when the default (the voters, at least 8) does not suit. */
  censusSize?: number
  /** The `countedCount` the hub serves when it is not the counted set's size. */
  servedCountedCount?: number
  /** The hub serves other params than the signed ones, which only a check's digest tells apart. */
  servesOtherParams?: boolean
  /** Frozen before protocol 14, under an earlier proof suite: the freeze does not bind the counted bodies. */
  legacyFreeze?: boolean
}

/** A description document, version 3 (SPEC.md "Election metadata"). */
export interface MockMetadata {
  v: 3
  salt: string
  title: string
  description: string
  layout: MockLayout
  groupSize?: number
  access: 'links' | 'email' | 'open'
  gate?: string
}

export interface MockWarden {
  wardenId: string
  slhPk: string
  displayName: string
  connected: boolean
}

export interface MockHub {
  url: string
  name: string
  /** 16: a hub before titles, timelines, activity and warden pages. */
  schema: 16 | 17
  wardens: MockWarden[]
  /** Newest first, as the API lists them. */
  elections: MockElection[]
}

const wardensOf = (hub: string, offline: number[] = []): MockWarden[] =>
  [1, 2, 3].map((i) => ({
    wardenId: mockHex(`${hub}/warden/${i}`),
    slhPk: mockHex(`${hub}/slh/${i}`),
    displayName: `${hub}-warden-${i}`,
    connected: !offline.includes(i),
  }))

const at = (minutesAgo: number) => new Date(Date.UTC(2026, 11, 16, 12, 0, 0) - minutesAgo * 60_000).toISOString().replace('.000Z', 'Z')

const MODE: MockMode = {
  numFields: 2,
  minValue: '0',
  maxValue: '1',
  uniqueValues: false,
  costExponent: 1,
  maxValueSum: '1',
  minValueSum: '1',
  costFromWeight: false,
  weighted: false,
}

/** Five fields of 0 to 3, weighted, three to a lane of 20-bit slots: two lanes. */
const WEIGHTED_POLICY: MockPolicy = {
  maxWeight: '4',
  mode: { ...MODE, numFields: 5, maxValue: '3', maxValueSum: '6', weighted: true },
  packing: { bits: 20, slots: 3, lanes: 2 },
}

/** A policy of one field a lane, so the lanes are the fields. */
const flat = (mode: Partial<MockMode>, maxWeight = '1'): MockPolicy => {
  const m = { ...MODE, ...mode }
  return { maxWeight, mode: m, packing: { bits: 20, slots: 1, lanes: m.numFields } }
}

/** The ballot mode of a layout (SPEC.md 4.5 table), as the SDK's `modeOfLayout` derives it. */
export const mockModeOf = (layout: MockLayout): Partial<MockMode> => {
  const n = layout.type === 'yesno' ? layout.statements.length : layout.options.length + (layout.type === 'single' && layout.blank ? 1 : 0)
  switch (layout.type) {
    case 'single':
      return { numFields: n, maxValue: '1', minValueSum: '1', maxValueSum: '1' }
    case 'multiple':
      return { numFields: n, maxValue: '1', minValueSum: String(layout.min), maxValueSum: String(layout.max) }
    case 'ranked':
      return { numFields: n, maxValue: String(n - 1), uniqueValues: true, minValueSum: String((n * (n - 1)) / 2), maxValueSum: String((n * (n - 1)) / 2) }
    case 'yesno':
      return { numFields: n, maxValue: '1', minValueSum: '0', maxValueSum: String(n) }
  }
}

const election = (hub: string, key: string, over: Partial<MockElection>): MockElection => {
  const e: MockElection = {
    key: `${hub}/${key}`,
    electionId: mockHex(`${hub}/election/${key}`),
    state: 'finished',
    failure: null,
    eligibility: hub === 'second' ? 'census' : 'csp',
    nu: 3,
    theta: 2,
    quorumQ: 2,
    numFields: 2,
    maxValue: '1048575',
    policy: null,
    fieldTally: null,
    start: at(600),
    end: at(540),
    batches: [],
    revotes: [],
    excluded: [],
    complaints: [],
    quarantined: [],
    rejected: [],
    tally: null,
    consistency: null,
    partials: [],
    abstains: [],
    freeze: null,
    ...over,
  }
  // Unless given, the policy is the description's layout, or one choice of two.
  if (!('policy' in over)) e.policy = flat(e.metadata ? mockModeOf(e.metadata.doc.layout) : {})
  if (!('numFields' in over) && e.policy) e.numFields = e.policy.packing.lanes
  if (!('freeze' in over) && (e.state === 'tallying' || e.state === 'finished')) e.freeze = { ready: [1, 2, 3], acks: [1, 2, 3] }
  return e
}

// Committee indices are 1-based, as the hub serves them.
const agree = (sums: string[], indexes = [1, 2, 3]) => indexes.map((index) => ({ index, sums }))

const BIG = '76861433640456465'

const option = (title: string, description = '') => ({ title, description })
const doc = (title: string, description: string, layout: MockLayout, over: Partial<MockMetadata> = {}): MockMetadata => ({
  v: 3,
  salt: '44c2a20e9a8d938e7145e9f111578d2c',
  title,
  description,
  layout,
  access: 'links',
  ...over,
})
const CHAIR = doc('Board chair 2026', 'Pick the chair of the neighbourhood association.\nOne name, or a blank vote.', {
  type: 'single',
  options: [option('Ana Soler', 'Treasurer since 2023'), option('Ben Okafor'), option('Chloe Dubois')],
  blank: true,
})
const PROJECTS = doc('Projects to fund', 'Pick one or two projects for next year.', {
  type: 'multiple',
  options: [option('Playground'), option('Bike parking'), option('Street trees')],
  min: 1,
  max: 2,
})
const DAYS = doc('Meeting day', 'Put the days in order, the best first.', {
  type: 'ranked',
  options: [option('Monday'), option('Wednesday'), option('Saturday')],
})
const MOTIONS = doc(
  'Assembly motions',
  'Approve any of the motions of the annual assembly.',
  {
    type: 'yesno',
    statements: [
      option('Approve the 2026 accounts'),
      option('Raise the yearly fee', 'From 20 to 25 euros.'),
      option('Renew the board'),
      option('Move the assembly to spring'),
      option('Open a second garden'),
      option('Publish the minutes online'),
    ],
  },
  { groupSize: 3 }
)
const GARDEN = doc(
  'Community garden opening hours',
  'An informal poll for everyone who uses the garden.',
  { type: 'single', options: [option('Mornings'), option('Evenings')] },
  { access: 'open', gate: 'https://gate.example.org' }
)
const SNACKS = doc('Snack poll', 'Which snack for the next assembly?', { type: 'single', options: [option('Fruit'), option('Biscuits')] })
// A document the election id does not bind: its words must never reach the page.
const FORGED = doc('Forged title', 'Forged description', { type: 'single', options: [option('Forged yes'), option('Forged no')] })
/** Above 2^53 and above any count of ballots: a field one dishonest ballot pushed near the modulus. */
export const BROKEN_TOTAL = '18446744069414584320'

/** A finished election of `doc`, with the board's ballots: 9 logged, 8 voters, 1 excluded, so 7 counted. */
const described = (e: (key: string, over: Partial<MockElection>) => MockElection, key: string, d: MockMetadata, tally: string[], minutes: number) =>
  e(key, {
    eligibility: 'census',
    censusSize: 12,
    batches: [4, 3, 2],
    revotes: [{ old: [0, 1], new: [2, 0] }],
    excluded: [[1, 2]],
    tally,
    consistency: 'consistent',
    partials: agree(tally),
    metadata: { doc: d },
    start: at(minutes),
    end: at(minutes - 60),
  })

const mainElections = (): MockElection[] => {
  const e = (key: string, over: Partial<MockElection>) => election('main', key, over)
  const named = [
    e('open', { state: 'ready', batches: [4, 4, 4], start: at(30), end: at(-90), metadata: { doc: GARDEN } }),
    e('ceremony', { state: 'key_ceremony', start: at(-10), end: at(-130) }),
    e('closing', { state: 'closing', batches: [5, 2], start: at(200), end: at(5), freeze: { ready: [1, 2], acks: [] } }),
    e('tallying', { state: 'tallying', batches: [3, 3], start: at(260), end: at(20), partials: agree(['4', '2'], [1]) }),
    // A weighted census election without a description, as the SDK's e2e makes one.
    e('main', {
      eligibility: 'census',
      policy: WEIGHTED_POLICY,
      maxValue: '13194152456204',
      batches: [4, 3, 2],
      revotes: [{ old: [0, 1], new: [2, 0] }],
      excluded: [[1, 2]],
      // Lanes: 4 + 3·2^20 + 0·2^40 and 5 + 2·2^20.
      tally: ['3145732', '2097157'],
      fieldTally: ['4', '3', '0', '5', '2'],
      consistency: 'consistent',
      partials: agree(['3145732', '2097157']),
      start: at(400),
      end: at(340),
    }),
    // 7 counted ballots each: chair 4 + 2 + 0 + 1 blank, projects 5 + 4 + 2, days 21 points.
    described(e, 'board', CHAIR, ['4', '2', '0', '1'], 460),
    described(e, 'projects', PROJECTS, ['5', '4', '2'], 470),
    described(e, 'days', DAYS, ['9', '8', '4'], 480),
    described(e, 'motions', MOTIONS, ['5', '2', '7', '0', '3', '6'], 490),
    // The same ballots, but the hub claims 9 counted: only a check's own count gives "did not approve".
    { ...described(e, 'inflated-count', MOTIONS, ['5', '2', '7', '0', '3', '6'], 500), servedCountedCount: 9 },
    // The hub serves other params with the description, under which the same lanes read otherwise.
    { ...described(e, 'forged-params', CHAIR, ['4', '2', '0', '1'], 510), servesOtherParams: true },
    e('broken-totals', {
      batches: [3],
      tally: [BROKEN_TOTAL, '2'],
      consistency: 'consistent',
      partials: agree([BROKEN_TOTAL, '2']),
      metadata: { doc: SNACKS },
      start: at(520),
      end: at(470),
    }),
    e('forged-description', {
      batches: [3],
      tally: ['2', '1'],
      consistency: 'consistent',
      partials: agree(['2', '1']),
      metadata: { doc: FORGED, tampered: true },
      start: at(580),
      end: at(530),
    }),
    e('weights', {
      policy: flat({ numFields: 3, maxValue: '1', weighted: true, minValueSum: '0', maxValueSum: '1' }, BIG),
      maxValue: BIG,
      batches: [2],
      tally: [BIG, '12', '0'],
      consistency: 'no_cross_check',
      partials: agree([BIG, '12', '0'], [1, 3]),
      abstains: [2],
      legacyFreeze: true,
      start: at(700),
      end: at(640),
    }),
    e('tampered', {
      batches: [3, 3],
      tally: ['4', '2'],
      consistency: 'consistent',
      partials: agree(['4', '2']),
      verifierOutcome: 'refuted',
      start: at(800),
      end: at(740),
    }),
    e('cutoff', {
      batches: [3, 2],
      tally: ['3', '2'],
      consistency: 'consistent',
      partials: agree(['3', '2']),
      verifierOutcome: 'incomplete',
      start: at(900),
      end: at(840),
    }),
    e('inconsistent', {
      state: 'failed',
      failure: 'inconsistent',
      batches: [3, 3],
      partials: [
        { index: 1, sums: ['4', '2'] },
        { index: 2, sums: ['4', '2'] },
        { index: 3, sums: ['9', '2'] },
      ],
      freeze: { ready: [1, 2, 3], acks: [1, 2, 3] },
      start: at(1000),
      end: at(940),
    }),
    e('ceremony-timeout', { state: 'failed', failure: 'ceremony_timeout', start: at(1100), end: at(1040) }),
    e('huge', {
      batches: { count: 2500, k: 100 },
      tally: ['140231', '109769'],
      consistency: 'consistent',
      partials: agree(['140231', '109769']),
      start: at(3000),
      end: at(1500),
    }),
  ]
  // Enough older elections for the list to need a second page.
  const archive = Array.from({ length: 14 }, (_, i) =>
    e(`archive-${i + 1}`, {
      batches: [2 + (i % 3)],
      tally: [String(1 + (i % 3)), '1'],
      consistency: 'consistent',
      partials: agree([String(1 + (i % 3)), '1']),
      start: at(5000 + i * 1440),
      end: at(4940 + i * 1440),
    })
  )
  return [...named, ...archive]
}

const secondElections = (): MockElection[] => {
  const e = (key: string, over: Partial<MockElection>) => election('second', key, { policy: WEIGHTED_POLICY, maxValue: '13194152456204', ...over })
  return [
    e('open', { state: 'ready', batches: [3, 3], start: at(40), end: at(-80) }),
    e('ceremony', { state: 'key_ceremony', start: at(-5), end: at(-125) }),
    e('closing', { state: 'closing', batches: [4, 1], start: at(180), end: at(4), freeze: { ready: [1, 2], acks: [] } }),
    e('tallying', { state: 'tallying', batches: [3, 2], start: at(240), end: at(15) }),
    e('main', {
      batches: [3, 3, 3],
      revotes: [{ old: [0, 2], new: [2, 1] }],
      excluded: [[1, 0]],
      complaints: [
        { index: 1, at: [1, 0], kind: 'seed', packageStatus: 'excluded' },
        { index: 2, at: [1, 1], kind: 'malformed', packageStatus: 'logged' },
      ],
      quarantined: [mockHex('second/main/quarantined')],
      rejected: [{ pkgDigest: mockHex('second/main/rejected'), rejectedBy: 1 }],
      // Lanes: 4 + 3·2^20 + 0·2^40 and 5 + 2·2^20.
      tally: ['3145732', '2097157'],
      fieldTally: ['4', '3', '0', '5', '2'],
      consistency: 'consistent',
      partials: agree(['3145732', '2097157']),
      start: at(420),
      end: at(360),
    }),
    e('many-proofs', {
      // Its policy is not served: the tally can only be shown as lanes, and its proofs not checked.
      policy: null,
      batches: { count: 30, k: 100 },
      tally: ['1702', '1298'],
      consistency: 'no_cross_check',
      partials: agree(['1702', '1298'], [1, 2]),
      freeze: { ready: [1, 2], acks: [1, 2] },
      start: at(2000),
      end: at(1400),
    }),
    // Small, and its policy lost too: a proof check has nothing to check against.
    e('lost-policy', {
      policy: null,
      legacyFreeze: true,
      batches: [3, 2],
      tally: ['3', '2'],
      consistency: 'consistent',
      partials: agree(['3', '2']),
      start: at(2300),
      end: at(2240),
    }),
    e('tally-timeout', { state: 'failed', failure: 'tally_timeout', batches: [2], start: at(2600), end: at(2540) }),
  ]
}

export const MOCK_HUBS: MockHub[] = [
  { url: MAIN_HUB, name: 'Test hub', schema: 17, wardens: wardensOf('main', [2]), elections: mainElections() },
  { url: SECOND_HUB, name: 'Second hub', schema: 16, wardens: wardensOf('second', [3]), elections: secondElections() },
]

export const mockHub = (url: string) => MOCK_HUBS.find((h) => h.url === url)

/** The trusted-wardens list of a mock hub, in the README format. */
export const mockTrustedList = (hub: MockHub) =>
  `# trusted wardens of the mock ${hub.name.toLowerCase()}\n` +
  hub.wardens.map((w) => `${w.slhPk} ${w.displayName}`).join('\n') +
  '\n'

const POLICY_PREFIX = 'mock-policy:'
/** The mock's policy file: not a real policy, only a name the mock `policy_view` resolves. */
export const mockPolicyBytes = (e: MockElection) => new TextEncoder().encode(`${POLICY_PREFIX}${e.electionId}`)
/** The election whose policy `bytes` are, if any. */
export const mockPolicyElection = (bytes: Uint8Array): MockElection | undefined => {
  const text = new TextDecoder().decode(bytes)
  if (!text.startsWith(POLICY_PREFIX)) return undefined
  const id = text.slice(POLICY_PREFIX.length)
  return MOCK_HUBS.flatMap((h) => h.elections).find((e) => e.electionId === id && e.policy !== null)
}
export const mockMetadataBytes = (e: MockElection) => new TextEncoder().encode(JSON.stringify(e.metadata?.doc ?? null))
/** The election a description's bytes are stored for, by its exact text. */
export const mockMetadataElection = (electionId: string): MockElection | undefined =>
  MOCK_HUBS.flatMap((h) => h.elections).find((e) => e.electionId === electionId && e.metadata)
export const mockParamsDigest = (e: MockElection) => mockHex(`${e.key}/params-digest`)

/** Where the mock serves each hub's trusted list, as an operator would. */
export const mockTrustedListUrl = (hub: MockHub) => `${hub.url}/mock/trusted.txt`

export const mockElection = (hub: MockHub, key: string) => {
  const found = hub.elections.find((e) => e.key.endsWith(`/${key}`))
  if (!found) throw new Error(`no mock election ${key}`)
  return found
}

// ---- derived data ------------------------------------------------------------------------------

export const batchCount = (e: MockElection) => (Array.isArray(e.batches) ? e.batches.length : e.batches.count)
export const batchSize = (e: MockElection, batchNo: number) =>
  Array.isArray(e.batches) ? e.batches[batchNo] : e.batches.k
export const ballotCount = (e: MockElection) =>
  Array.isArray(e.batches) ? e.batches.reduce((a, b) => a + b, 0) : e.batches.count * e.batches.k
export const voterCount = (e: MockElection) => ballotCount(e) - e.revotes.length
/** The size of the counted set a check rebuilds: each voter's latest ballot, minus the excluded. */
export const countedCount = (e: MockElection) => voterCount(e) - e.excluded.length

const same = (a: Coord, b: Coord) => a[0] === b[0] && a[1] === b[1]
const offsetOf = (e: MockElection, [batchNo, position]: Coord) =>
  (Array.isArray(e.batches) ? e.batches.slice(0, batchNo).reduce((a, b) => a + b, 0) : batchNo * e.batches.k) +
  position

export const pkgDigestAt = (e: MockElection, [b, p]: Coord) => mockHex(`${e.key}/pkg/${b}/${p}`)
export const paramsHexOf = (e: MockElection) => [0, 1, 2, 3].map((i) => mockHex(`${e.key}/params/${i}`)).join('')
/** Params that name the election but are not the ones it was created with: a receipt not of this election. */
/** The digest `params_digest` gives for the hex of `e`'s params or of its other params. */
export const paramsDigestOfHex = (hex: string) => {
  for (const e of MOCK_HUBS.flatMap((h) => h.elections)) {
    if (hex === paramsHexOf(e)) return mockParamsDigest(e)
    if (hex === otherParamsHexOf(e)) return mockHex(`${e.key}/other-params-digest`)
  }
  return undefined
}
export const otherParamsHexOf = (e: MockElection) => [0, 1, 2, 3].map((i) => mockHex(`${e.key}/other-params/${i}`)).join('')
export const logHeadAt = (e: MockElection, batchNo: number) => mockHex(`${e.key}/head/${batchNo}`)

/** Whether exclusions are known yet: from the frozen exclusion set on. */
export const exclusionsKnown = (e: MockElection) =>
  e.state === 'tallying' || e.state === 'finished' || (e.state === 'failed' && e.failure !== 'ceremony_timeout')

export const ballotAt = (e: MockElection, coord: Coord) => {
  const revote = e.revotes.find((r) => same(r.old, coord))
  // A revote carries its voter's id on both ballots.
  const voterCoord = revote ? revote.new : coord
  const excluded = exclusionsKnown(e) ? e.excluded.some((x) => same(x, coord)) : null
  const superseded = Boolean(revote)
  const castAt = new Date(Date.parse(e.start) + (offsetOf(e, coord) + 1) * 60_000).toISOString().replace('.000Z', 'Z')
  return {
    position: coord[1],
    pkgDigest: pkgDigestAt(e, coord),
    voterId: mockHex(`${e.key}/voter/${voterCoord[0]}/${voterCoord[1]}`),
    castAt,
    sizeBytes: 21_540 + (offsetOf(e, coord) % 7) * 4,
    superseded,
    excluded,
    counted: e.state === 'finished' ? !superseded && excluded !== true : null,
  }
}

/** The position of a logged package, for elections small enough to index. */
export const findBallot = (e: MockElection, pkgDigest: string): Coord | undefined => {
  if (ballotCount(e) > 10_000) return undefined
  for (let b = 0; b < batchCount(e); b++) {
    for (let p = 0; p < batchSize(e, b); p++) {
      if (pkgDigestAt(e, [b, p]) === pkgDigest) return [b, p]
    }
  }
  return undefined
}

const fromHex = (hex: string) => hex.match(/../g)!.map((b) => parseInt(b, 16))
/** A ballot's 130-character verification code: `0x01 || election id || package digest || params digest`. */
export const mockReceiptCode = (e: MockElection, coord: Coord, paramsDigest = mockParamsDigest(e)) =>
  btoa(String.fromCharCode(1, ...fromHex(e.electionId), ...fromHex(pkgDigestAt(e, coord)), ...fromHex(paramsDigest)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '')
/** The parts of a mock code, or `undefined` when it is not one. */
export const mockCodeParts = (code: string) => {
  if (!/^[A-Za-z0-9_-]{130}$/.test(code)) return undefined
  const bytes = Array.from(atob(code.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))
  if (bytes.length !== 97 || bytes[0] !== 1) return undefined
  const hex = (from: number) => bytes.slice(from, from + 32).map((b) => b.toString(16).padStart(2, '0')).join('')
  return { electionId: hex(1), pkgDigest: hex(33), paramsDigest: hex(65) }
}
/** A receipt file for a ballot, as `wardens-cli vote --receipt-out` writes it. */
export const mockReceipt = (e: MockElection, coord: Coord, paramsHex = paramsHexOf(e)) => ({
  electionId: e.electionId,
  pkgDigest: pkgDigestAt(e, coord),
  paramsHex,
})
