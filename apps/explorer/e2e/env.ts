/**
 * Where the suite points. Against the docker test network every value comes from the
 * environment; with E2E_MOCK=1 they default to the mock hubs that `vite` serves.
 *
 *   EXPLORER_URL            the explorer (playwright.config.ts)
 *   HUB_URL                 the hub, as the browser reaches it
 *   TRUSTED_URL             URL of the hub's trusted-wardens list
 *   RECEIPT_FILE            path of a receipt file of a counted ballot
 *   E2E_DEMO_FILE           demo.json of the SDK e2e: the census election (id, lanes, field tally,
 *                           revote) and one election per layout in census and CSP mode
 *   E2E_DESCRIBED_FILE      votingapp-elections.json of the voting app's suite: the elections it made, one per access mode
 *   E2E_STRICT              1: every value above is required, and a skipped test fails the run
 */
import { readFileSync } from 'node:fs'
import { MOCK_HUBS, mockElection, mockReceipt, mockTrustedListUrl, pkgDigestAt, type MockHub } from '../src/mocks/fixtures'

export const MOCK = process.env.E2E_MOCK === '1'
export const STRICT = process.env.E2E_STRICT === '1'

const [mockMain, mockSecond] = MOCK_HUBS
const env = (name: string) => process.env[name] || undefined

export type Layout = 'single' | 'multiple' | 'ranked' | 'yesno'

/** demo.json of the SDK e2e (packages/wardens-sdk-js/test/e2e/network.test.ts). */
interface Demo {
  census: { electionId: string; tally: string[]; fieldTally: string[] | null; revote: { first: string; final: string } }
  layouts: LayoutElection[]
}
/** An election of one layout, finished, with its tally per field. */
export interface LayoutElection {
  layout: Layout
  eligibility: 'census' | 'csp'
  electionId: string
  fieldTally: string[]
}
const demoFile = env('E2E_DEMO_FILE')
const demo = demoFile ? (JSON.parse(readFileSync(demoFile, 'utf8')) as Demo) : undefined

export interface HubUnderTest {
  name: string
  url: string
  trustedListUrl?: string
  /** A finished election without a description, when known: its packed lanes, its fields and its revote. */
  electionId?: string
  tally?: string[]
  fieldTally?: string[]
  revote?: { first: string; final: string }
}

const mockCensus = mockElection(mockMain, 'main')

export const HUB: HubUnderTest = {
  name: 'test',
  url: env('HUB_URL') ?? mockMain.url,
  trustedListUrl: env('TRUSTED_URL') ?? (MOCK ? mockTrustedListUrl(mockMain) : undefined),
  electionId: demo?.census.electionId ?? (MOCK ? mockCensus.electionId : undefined),
  tally: demo?.census.tally ?? (MOCK ? (mockCensus.tally ?? undefined) : undefined),
  fieldTally: demo?.census.fieldTally ?? (MOCK ? (mockCensus.fieldTally ?? undefined) : undefined),
  revote:
    demo?.census.revote ??
    (MOCK ? { first: pkgDigestAt(mockCensus, mockCensus.revotes[0].old), final: pkgDigestAt(mockCensus, mockCensus.revotes[0].new) } : undefined),
}

/** The mock's second hub, for the cases that need two: none on the test network. */
export const SECOND: HubUnderTest | undefined = MOCK
  ? { name: 'second', url: mockSecond.url, trustedListUrl: mockTrustedListUrl(mockSecond) }
  : undefined

/** A mock hub as the helpers take one. */
export const asHub = (h: MockHub): HubUnderTest => ({ name: h.name, url: h.url, trustedListUrl: mockTrustedListUrl(h) })

const MOCK_LAYOUTS: [Layout, string][] = [
  ['single', 'board'],
  ['multiple', 'projects'],
  ['ranked', 'days'],
  ['yesno', 'motions'],
]

/** One finished election per layout: the SDK e2e's eight, or the mock's four. */
export const LAYOUTS: LayoutElection[] =
  demo?.layouts ??
  (MOCK
    ? MOCK_LAYOUTS.map(([layout, key]) => {
        const e = mockElection(mockMain, key)
        return { layout, eligibility: e.eligibility, electionId: e.electionId, fieldTally: e.fieldTally ?? (e.tally as string[]) }
      })
    : [])

if (STRICT) {
  const required = {
    EXPLORER_URL: env('EXPLORER_URL'),
    HUB_URL: env('HUB_URL'),
    TRUSTED_URL: HUB.trustedListUrl,
    RECEIPT_FILE: env('RECEIPT_FILE'),
    E2E_DEMO_FILE: demo,
  }
  const missing = Object.entries(required).filter(([, value]) => !value)
  if (missing.length > 0) throw new Error(`E2E_STRICT=1 needs ${missing.map(([name]) => name).join(', ')}`)
}

/** One election made by the voting app's suite (apps/votingapp/e2e/helpers.ts). */
export interface DescribedElection {
  mode: 'links' | 'email' | 'open'
  electionId: string
  /** The voter's final code: counted. */
  code: string
  /** The same voter's earlier code: replaced. */
  replacedCode: string
  title: string
  voters: number
  ballots: number
}

/** The elections of the voting app's suite, or none when the file is not given (strict mode requires it). */
export const described = (): DescribedElection[] => {
  const file = env('E2E_DESCRIBED_FILE')
  if (!file) {
    if (STRICT) throw new Error('E2E_STRICT=1 needs E2E_DESCRIBED_FILE for the described elections')
    return []
  }
  return JSON.parse(readFileSync(file, 'utf8')) as DescribedElection[]
}

/** A receipt of a counted ballot, as JSON text, or `undefined` when none is given. */
export const countedReceipt = (): string | undefined => {
  const file = env('RECEIPT_FILE')
  if (file) return readFileSync(file, 'utf8')
  return MOCK ? JSON.stringify(mockReceipt(mockCensus, [2, 1])) : undefined
}
