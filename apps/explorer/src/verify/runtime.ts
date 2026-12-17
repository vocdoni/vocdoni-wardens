import type { WardensRuntime } from '@vocdoni/wardens-sdk'

let runtime: WardensRuntime | undefined

/** The runtime of the app's checks and list fingerprints: the SDK's default unless one was set. */
export const verifierRuntime = (): WardensRuntime | undefined => runtime

/** Development only (the mock verifier): set before the app renders, never changed afterwards. */
export const setVerifierRuntime = (next: WardensRuntime) => {
  runtime = next
}
