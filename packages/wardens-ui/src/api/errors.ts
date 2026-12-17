import { ExplorerApiError, ExplorerErrorCode, HubError, HubNetworkError } from '@vocdoni/wardens-sdk'

/** An error in the reader's terms. */
export interface ErrorView {
  title: string
  detail: string
  /** Extra advice, e.g. about mixed content. */
  hint?: string
  /** The hub could not be read at all, so changing hub is the way forward. */
  hubProblem: boolean
  notFound: boolean
}

const LOCAL = /^(localhost|127\.0\.0\.1|\[::1\])$/

/** Whether an https page is asking an http hub, which browsers block unless the hub is local. */
export const isMixedContent = (pageProtocol: string, hubUrl: string): boolean => {
  try {
    const hub = new URL(hubUrl)
    return pageProtocol === 'https:' && hub.protocol === 'http:' && !LOCAL.test(hub.hostname)
  } catch {
    return false
  }
}

const mixedContentHint = (noun: string) =>
  'This page is served over https and the hub over http. Browsers block that (mixed content): use an https hub ' +
  `URL, or open this ${noun} over http.`

/** `noun` names the app, as in `AppConfig`. */
export const describeError = (
  err: unknown,
  hubUrl: string,
  noun: string,
  pageProtocol = window.location.protocol
): ErrorView => {
  // Any other HubError is an answer that is not the explorer API's: not a hub that serves it.
  if (err instanceof HubError) {
    const timedOut = err instanceof HubNetworkError && err.timedOut
    return {
      title: timedOut ? 'The hub did not answer' : 'Hub unreachable',
      detail: timedOut
        ? `${hubUrl} did not answer in time.`
        : `${hubUrl} is unreachable, or not a hub that serves this ${noun} (CORS).`,
      hint: isMixedContent(pageProtocol, hubUrl) ? mixedContentHint(noun) : undefined,
      hubProblem: true,
      notFound: false,
    }
  }
  if (err instanceof ExplorerApiError) {
    if (err.busy) {
      return {
        title: 'The hub is busy',
        detail: 'Its explorer readers are full. The page retries on its own.',
        hubProblem: false,
        notFound: false,
      }
    }
    if (err.apiCode === ExplorerErrorCode.OverBudget) {
      return {
        title: 'Too much work for the hub',
        detail: 'This page needs more than the hub allows one request. Retrying will not help; try a smaller page.',
        hubProblem: false,
        notFound: false,
      }
    }
    return {
      title: err.notFound ? 'Not found on this hub' : 'The hub refused the request',
      detail: `${err.detail || err.message} (code ${err.apiCode})`,
      hubProblem: false,
      notFound: err.notFound,
    }
  }
  return {
    title: 'Something went wrong',
    detail: err instanceof Error ? err.message : String(err),
    hubProblem: false,
    notFound: false,
  }
}
