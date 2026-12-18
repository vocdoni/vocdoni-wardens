import type { GateConfig } from '@vocdoni/wardens-sdk'
import { describe, expect, it } from 'vitest'
import { GATE_DOWN, gateOffer, INSECURE_GATE, NO_GATE, NO_MAIL, OTHER_HUB, resolveGateUrl, sameGate, UNKNOWN_GATE, voterGate } from './gate'

const config = (change: Partial<GateConfig> = {}): GateConfig => ({
  hub: 'https://hub.example.org',
  cspPublicKey: 'ab',
  mail: true,
  limits: {},
  ...change,
})

const base = { gateUrl: 'https://gate.example.org', hubUrl: 'https://hub.example.org', pageProtocol: 'https:' }

describe('gateOffer', () => {
  it('offers both gate modes when the gate serves this hub and can mail', () => {
    expect(gateOffer({ ...base, config: config() })).toEqual({})
    // A trailing slash or a path on either side does not change the hub's origin.
    expect(gateOffer({ ...base, hubUrl: 'https://hub.example.org/', config: config({ hub: 'https://hub.example.org/x' }) })).toEqual({})
  })

  it('refuses both when the gate works for another hub', () => {
    const offer = gateOffer({ ...base, config: config({ hub: 'https://other.example.org' }) })
    expect(offer).toEqual({ email: OTHER_HUB, open: OTHER_HUB })
    expect(gateOffer({ ...base, config: config({ hub: 'http://hub.example.org' }) }).open).toBe(OTHER_HUB)
    expect(gateOffer({ ...base, config: config({ hub: 'not a url' }) }).email).toBe(OTHER_HUB)
  })

  it('refuses e-mail only when the gate cannot mail', () => {
    expect(gateOffer({ ...base, config: config({ mail: false }) })).toEqual({ email: NO_MAIL })
  })

  it('refuses both without a gate, while it loads and when it does not answer', () => {
    expect(gateOffer({ ...base, gateUrl: undefined, config: undefined })).toEqual({ email: NO_GATE, open: NO_GATE })
    expect(gateOffer({ ...base, config: null })).toEqual({ email: GATE_DOWN, open: GATE_DOWN })
    const loading = gateOffer({ ...base, config: undefined })
    expect(loading.email).toBeTruthy()
    expect(loading.open).toBeTruthy()
  })

  it('refuses an http gate from an https page, before asking it anything', () => {
    const offer = gateOffer({ ...base, gateUrl: 'http://gate.example.org', config: config() })
    expect(offer).toEqual({ email: INSECURE_GATE, open: INSECURE_GATE })
    // A page served over http, as on a local test network, may use an http gate.
    expect(gateOffer({ gateUrl: 'http://localhost:8095', hubUrl: 'http://localhost:8700', pageProtocol: 'http:', config: config({ hub: 'http://localhost:8700' }) })).toEqual({})
  })
})

describe('voterGate', () => {
  it('uses the description’s gate only when it is the configured one', () => {
    expect(voterGate('https://gate.example.org', 'https://gate.example.org/', 'https:')).toEqual({ url: 'https://gate.example.org' })
    expect(voterGate('https://gate.example.org/v1/', 'https://gate.example.org/v1', 'https:')).toEqual({ url: 'https://gate.example.org/v1' })
  })

  it('refuses a gate this app does not know', () => {
    expect(voterGate('https://evil.example.org', 'https://gate.example.org', 'https:')).toEqual({ refusal: UNKNOWN_GATE })
    expect(voterGate('https://gate.example.org/other', 'https://gate.example.org', 'https:')).toEqual({ refusal: UNKNOWN_GATE })
    expect(voterGate('http://gate.example.org', 'https://gate.example.org', 'https:')).toEqual({ refusal: UNKNOWN_GATE })
    expect(voterGate('https://gate.example.org', undefined, 'https:')).toEqual({ refusal: UNKNOWN_GATE })
    expect(voterGate(undefined, 'https://gate.example.org', 'https:')).toEqual({ refusal: UNKNOWN_GATE })
  })

  it('refuses an http gate from an https page', () => {
    expect(voterGate('http://gate.example.org', 'http://gate.example.org', 'https:')).toEqual({ refusal: INSECURE_GATE })
    expect(voterGate('http://gate.example.org', 'http://gate.example.org', 'http:')).toEqual({ url: 'http://gate.example.org' })
  })
})

describe('gate urls', () => {
  it('compares origins and paths, ignoring a trailing slash', () => {
    expect(sameGate('https://g.example.org', 'https://g.example.org/')).toBe(true)
    expect(sameGate('https://g.example.org:8443', 'https://g.example.org')).toBe(false)
    expect(sameGate('https://user@g.example.org', 'https://g.example.org')).toBe(false)
    expect(sameGate('https://g.example.org?x=1', 'https://g.example.org')).toBe(false)
    expect(sameGate(undefined, undefined)).toBe(false)
  })

  it('reads the configured gate from the runtime config, then the build', () => {
    expect(resolveGateUrl({ runtime: { GATE_URL: 'https://a.example.org/' }, build: 'https://b.example.org' })).toBe('https://a.example.org')
    expect(resolveGateUrl({ runtime: { GATE_URL: ' ' }, build: 'https://b.example.org' })).toBe('https://b.example.org')
    expect(resolveGateUrl({ runtime: { GATE_URL: 'javascript:alert(1)' } })).toBeUndefined()
    expect(resolveGateUrl({})).toBeUndefined()
  })
})
