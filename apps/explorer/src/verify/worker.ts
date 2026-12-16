/**
 * The verifier's Web Worker. The message loop is the SDK's; this file only says where the wasm
 * package comes from: the scripted mock, a URL, or the package built into `src/verify/pkg`.
 */
import type { VerifierModule } from '@vocdoni/wardens-sdk'
import { serveVerifier } from '@vocdoni/wardens-sdk/worker'

// Empty when the package was not built, so the app still builds and says so at run time.
const bundled = import.meta.glob<VerifierModule>('./pkg/*.js')

const load = async (): Promise<VerifierModule> => {
  if (import.meta.env.VITE_VERIFY_MOCK) return import('~mocks/verifierModule')
  const url = import.meta.env.VITE_VERIFY_PKG_URL
  if (url) return (await import(/* @vite-ignore */ url)) as VerifierModule
  const entry = Object.entries(bundled).find(([path]) => !path.endsWith('_bg.js'))
  if (!entry) throw new Error('this explorer was built without the verifier (no wasm package in src/verify/pkg)')
  return entry[1]()
}

serveVerifier(load)
