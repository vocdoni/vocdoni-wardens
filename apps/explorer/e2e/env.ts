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
 */
import { readFileSync } from 'node:fs'
import { MOCK_HUBS, mockElection, mockReceipt, mockTrustedListUrl } from '../src/mocks/fixtures'

export const MOCK = process.env.E2E_MOCK === '1'

const [mockStock, mockVerified] = MOCK_HUBS
const env = (name: string) => process.env[name] || undefined
const tally = (name: string, mock: string[] | null) => env(name)?.split(',') ?? (MOCK ? (mock ?? undefined) : undefined)

export interface HubUnderTest {
  name: 'stock' | 'verified'
  url: string
  verified: boolean
  trustedListUrl?: string
  /** Tally of the newest finished election, when known. */
  tally?: string[]
}

export const STOCK: HubUnderTest = {
  name: 'stock',
  url: env('STOCK_HUB_URL') ?? mockStock.url,
  verified: false,
  trustedListUrl: env('STOCK_TRUSTED_URL') ?? (MOCK ? mockTrustedListUrl(mockStock) : undefined),
  tally: tally('STOCK_TALLY', mockElection(mockStock, 'main').tally),
}

export const VERIFIED: HubUnderTest = {
  name: 'verified',
  url: env('VERIFIED_HUB_URL') ?? mockVerified.url,
  verified: true,
  trustedListUrl: env('VERIFIED_TRUSTED_URL') ?? (MOCK ? mockTrustedListUrl(mockVerified) : undefined),
  tally: tally('VERIFIED_TALLY', mockElection(mockVerified, 'main').tally),
}

export const HUBS = [STOCK, VERIFIED]

/** A receipt of a counted ballot on the verified hub, as JSON text, or `undefined` when none is given. */
export const verifiedReceipt = (): string | undefined => {
  const file = env('VERIFIED_RECEIPT_FILE')
  if (file) return readFileSync(file, 'utf8')
  return MOCK ? JSON.stringify(mockReceipt(mockElection(mockVerified, 'main'), [2, 1])) : undefined
}
