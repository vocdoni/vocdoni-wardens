import type { GateConfig } from '@vocdoni/wardens-sdk'

/** The gate this app was configured with: the runtime config, then the build-time value. */
export const resolveGateUrl = (sources: { runtime?: { GATE_URL?: string }; build?: string }): string | undefined => {
  for (const raw of [sources.runtime?.GATE_URL, sources.build]) {
    const url = parse(raw)
    if (url) return trim(url)
  }
  return undefined
}

export const readGateUrl = (): string | undefined =>
  resolveGateUrl({
    runtime: typeof window === 'undefined' ? undefined : window.__RUNTIME_CONFIG__,
    build: import.meta.env.VITE_GATE_URL,
  })

const parse = (raw?: string): URL | undefined => {
  if (!raw?.trim()) return undefined
  try {
    const url = new URL(raw.trim())
    // The document rule (`gate_url_ok`): http or https, no credentials, query or fragment.
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined
    if (url.username || url.password || url.search || url.hash) return undefined
    return url
  } catch {
    return undefined
  }
}

const trim = (url: URL) => `${url.origin}${url.pathname.replace(/\/+$/, '')}`

/** Two gate URLs name the same service: same origin, same path once a trailing `/` is dropped. */
export const sameGate = (a: string | undefined, b: string | undefined): boolean => {
  const x = parse(a)
  const y = parse(b)
  return Boolean(x && y && trim(x) === trim(y))
}

const origin = (raw: string): string | undefined => {
  try {
    return new URL(raw).origin
  } catch {
    return undefined
  }
}

export const NO_GATE = 'This site has no invitation service, so it can only make personal links.'
export const INSECURE_GATE = 'This page is served over https and its invitation service is not, so the service cannot be used from here.'
export const GATE_DOWN = 'The invitation service did not answer. Try again in a moment.'
export const OTHER_HUB = 'The invitation service of this site works for another voting service, not the one this vote would be created on.'
export const NO_MAIL = 'The invitation service of this site cannot send e-mail.'
export const UNKNOWN_GATE = 'This vote uses an invitation service that this app does not know, so you cannot vote in it from here.'

/** A secure page must not talk to an insecure gate: the browser would block it anyway. */
const insecure = (gateUrl: string, pageProtocol: string) => pageProtocol === 'https:' && gateUrl.startsWith('http:')

export interface GateOffer {
  /** Why e-mail invitations are not offered; nothing when they are. */
  email?: string
  /** Why open access is not offered; nothing when it is. */
  open?: string
}

/**
 * Which gate modes the organizer may pick for an election on `hubUrl`. `config` is the gate's
 * `/config` answer, `null` when the request failed and `undefined` while it is loading.
 */
export const gateOffer = (args: {
  gateUrl: string | undefined
  config: GateConfig | null | undefined
  hubUrl: string
  pageProtocol: string
}): GateOffer => {
  const both = (reason: string): GateOffer => ({ email: reason, open: reason })
  if (!args.gateUrl) return both(NO_GATE)
  if (insecure(args.gateUrl, args.pageProtocol)) return both(INSECURE_GATE)
  if (args.config === undefined) return both('Checking the invitation service.')
  if (args.config === null) return both(GATE_DOWN)
  const gateHub = origin(args.config.hub)
  if (!gateHub || gateHub !== origin(args.hubUrl)) return both(OTHER_HUB)
  return args.config.mail ? {} : { email: NO_MAIL }
}

/** The gate a voter page may use for an election whose description names `metadataGate`. */
export const voterGate = (
  metadataGate: string | undefined,
  configured: string | undefined,
  pageProtocol: string
): { url: string } | { refusal: string } => {
  if (!configured || !sameGate(metadataGate, configured)) return { refusal: UNKNOWN_GATE }
  if (insecure(configured, pageProtocol)) return { refusal: INSECURE_GATE }
  return { url: trim(parse(configured) as URL) }
}
