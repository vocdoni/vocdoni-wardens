/**
 * Where the suite points. Against the docker test network every value comes from the
 * environment; with E2E_MOCK=1 they default to the mock hubs that `vite` serves.
 *
 *   EXPLORER_URL            the explorer (playwright.config.ts)
 *   STOCK_HUB_URL           the stock hub, as the browser reaches it
 *   VERIFIED_HUB_URL        the verified hub, as the browser reaches it
 *   STOCK_TRUSTED_URL       URL of the stock hub's trusted-wardens list
 *   VERIFIED_TRUSTED_URL    URL of the verified hub's trusted-wardens list
 *   VERIFIED_RECEIPT_FILE   path of a receipt file of a counted ballot on the verified hub
 *   STOCK_TALLY             expected tally of the stock hub's newest finished election, "5,3"
 *   VERIFIED_TALLY          the same for the verified hub
 *   E2E_DEMO_FILE           demo.json of the SDK e2e: per hub the election id, tally (and the
 *                           verified one's decoded field tally) and revote
 *   E2E_DESCRIBED_FILE     votingapp-elections.json of the voting app's suite: the elections it made, one per access mode
 *   E2E_STRICT              1: every value above is required, and a skipped test fails the run
 */
import { readFileSync } from 'node:fs'
import { MOCK_HUBS, mockElection, mockReceipt, mockTrustedListUrl } from '../src/mocks/fixtures'

export const MOCK = process.env.E2E_MOCK === '1'
export const STRICT = process.env.E2E_STRICT === '1'

const [mockStock, mockVerified] = MOCK_HUBS
const env = (name: string) => process.env[name] || undefined

/** What the SDK e2e ran on one hub (packages/wardens-sdk-js/test/e2e/network.test.ts). */
interface DemoElection {
  electionId: string
  tally: string[]
  /** The verified election's tally per ballot field; `tally` is then its packed lanes. */
  fieldTally?: string[] | null
  revote: { first: string; final: string }
}
const demoFile = env('E2E_DEMO_FILE')
const demo = demoFile
  ? (JSON.parse(readFileSync(demoFile, 'utf8')) as Record<'stock' | 'verified', DemoElection>)
  : undefined

const tally = (name: string, mock: string[] | null, fromDemo?: DemoElection) =>
  env(name)?.split(',') ?? fromDemo?.tally ?? (MOCK ? (mock ?? undefined) : undefined)

export interface HubUnderTest {
  name: 'stock' | 'verified'
  url: string
  verified: boolean
  trustedListUrl?: string
  /** Tally of the newest finished election, when known: per field, or per packed lane when verified. */
  tally?: string[]
  /** The verified hub's tally decoded into its ballot fields, when known. */
  fieldTally?: string[]
  /** The newest finished election and its revote (first and final ballot), when known. */
  electionId?: string
  revote?: { first: string; final: string }
}

export const STOCK: HubUnderTest = {
  name: 'stock',
  url: env('STOCK_HUB_URL') ?? mockStock.url,
  verified: false,
  trustedListUrl: env('STOCK_TRUSTED_URL') ?? (MOCK ? mockTrustedListUrl(mockStock) : undefined),
  tally: tally('STOCK_TALLY', mockElection(mockStock, 'main').tally, demo?.stock),
  electionId: demo?.stock.electionId,
  revote: demo?.stock.revote,
}

export const VERIFIED: HubUnderTest = {
  name: 'verified',
  url: env('VERIFIED_HUB_URL') ?? mockVerified.url,
  verified: true,
  trustedListUrl: env('VERIFIED_TRUSTED_URL') ?? (MOCK ? mockTrustedListUrl(mockVerified) : undefined),
  tally: tally('VERIFIED_TALLY', mockElection(mockVerified, 'main').tally, demo?.verified),
  fieldTally: demo?.verified.fieldTally ?? (MOCK ? (mockElection(mockVerified, 'main').fieldTally ?? undefined) : undefined),
  electionId: demo?.verified.electionId,
  revote: demo?.verified.revote,
}

export const HUBS = [STOCK, VERIFIED]

if (STRICT) {
  const required = {
    EXPLORER_URL: env('EXPLORER_URL'),
    STOCK_HUB_URL: env('STOCK_HUB_URL'),
    VERIFIED_HUB_URL: env('VERIFIED_HUB_URL'),
    STOCK_TRUSTED_URL: STOCK.trustedListUrl,
    VERIFIED_TRUSTED_URL: VERIFIED.trustedListUrl,
    VERIFIED_RECEIPT_FILE: env('VERIFIED_RECEIPT_FILE'),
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

/** A receipt of a counted ballot on the verified hub, as JSON text, or `undefined` when none is given. */
export const verifiedReceipt = (): string | undefined => {
  const file = env('VERIFIED_RECEIPT_FILE')
  if (file) return readFileSync(file, 'utf8')
  return MOCK ? JSON.stringify(mockReceipt(mockElection(mockVerified, 'main'), [2, 1])) : undefined
}
