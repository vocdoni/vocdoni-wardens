import { MOCK_HUBS } from '~mocks/fixtures'
import { answerMockHub } from '~mocks/hub'

const LATENCY_MS = 40

/**
 * Replaces `fetch` so that requests to the mock hubs are answered from the fixtures. Any other
 * hub-looking origin fails as an unreachable host would; same-origin requests pass through.
 */
export const installMockHubs = (target: typeof globalThis = globalThis) => {
  const realFetch = target.fetch?.bind(target)
  target.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url, target.location?.href)
    if (target.location && url.origin === target.location.origin) return realFetch(input, init)

    await new Promise((resolve) => setTimeout(resolve, LATENCY_MS))
    const hub = MOCK_HUBS.find((h) => url.href.startsWith(`${h.url}/`))
    const answer = hub && answerMockHub(hub, url.pathname, url.searchParams)
    if (!answer) throw new TypeError('Failed to fetch')
    if (answer.text !== undefined) {
      return new Response(answer.text, { status: answer.status, headers: { 'content-type': 'text/plain' } })
    }
    return new Response(JSON.stringify(answer.body), {
      status: answer.status,
      headers: { 'content-type': 'application/json' },
    })
  }
}
