import { describe, expect, it } from 'vitest'
import { hubQuery, readHubParam } from './hubParam'

const HUBS = ['http://localhost:8700', 'https://hub.example.org']

describe('readHubParam', () => {
  it('keeps the hub in use without the parameter', () => {
    expect(readHubParam('', HUBS, HUBS[0])).toEqual({ status: 'current' })
    expect(readHubParam('?other=1', HUBS, HUBS[0])).toEqual({ status: 'current' })
  })

  it('switches to a configured hub, however the link wrote it', () => {
    expect(readHubParam('?hub=https%3A%2F%2Fhub.example.org', HUBS, HUBS[0])).toEqual({ status: 'switch', url: 'https://hub.example.org' })
    expect(readHubParam('?hub=https://hub.example.org/', HUBS, HUBS[0])).toEqual({ status: 'switch', url: 'https://hub.example.org' })
    expect(readHubParam('?hub=https://hub.example.org', HUBS, HUBS[1])).toEqual({ status: 'current' })
  })

  it('refuses a hub outside the configured list, and text that is not a hub', () => {
    expect(readHubParam('?hub=https://evil.example.org', HUBS, HUBS[0])).toEqual({ status: 'refused' })
    expect(readHubParam('?hub=javascript:alert(1)', HUBS, HUBS[0])).toEqual({ status: 'refused' })
    expect(readHubParam('?hub=', HUBS, HUBS[0])).toEqual({ status: 'refused' })
    // The hub in use is not enough: a reader's own hub setting does not make a link trusted.
    expect(readHubParam('?hub=https://mine.example.org', HUBS, 'https://mine.example.org')).toEqual({ status: 'refused' })
  })
})

describe('hubQuery', () => {
  it('names the hub only when it is not the default', () => {
    expect(hubQuery(HUBS[0], HUBS[0])).toBe('')
    expect(hubQuery(HUBS[1], HUBS[0])).toBe('?hub=https%3A%2F%2Fhub.example.org')
    expect(readHubParam(hubQuery(HUBS[1], HUBS[0]), HUBS, HUBS[0])).toEqual({ status: 'switch', url: HUBS[1] })
  })
})
