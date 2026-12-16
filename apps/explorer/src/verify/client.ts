import { createVerifierWorker, type Verifier } from '@vocdoni/wardens-sdk'

let shared: Verifier | undefined

/**
 * The app's one verifier: the SDK's worker client over `./worker.ts`. One worker is enough, as
 * runs are sequential, and the SDK replaces it after a cancel or a trap.
 */
export const getVerifier = (): Verifier => {
  shared ??= createVerifierWorker(() => new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' }))
  return shared
}
