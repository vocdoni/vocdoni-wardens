import { HubResponseTooLargeError, readBody } from '@vocdoni/wardens-sdk'

/** The largest trusted list read from the operator's URL; a real list is a few kilobytes. */
export const MAX_LIST_BYTES = 1024 * 1024

/** The operator's trusted list as text. A larger body is refused before it is read in full. */
export const fetchConfigList = async (url: string, fetchImpl: typeof fetch = (i, init) => fetch(i, init)): Promise<string> => {
  let response: Response
  try {
    response = await fetchImpl(url, { redirect: 'error' })
  } catch {
    throw new Error('the list URL is unreachable')
  }
  if (!response.ok) throw new Error(`HTTP ${response.status}`)
  try {
    return new TextDecoder().decode(await readBody(response, MAX_LIST_BYTES, url))
  } catch (err) {
    if (err instanceof HubResponseTooLargeError) throw new Error('the list is larger than 1 MiB')
    throw new Error('the list could not be read')
  }
}
