// The page every bundler fixture builds: both runtime modes, init() and the wasm self test.
import { WardensSDK } from '@vocdoni/wardens-sdk'

const hubUrl = new URLSearchParams(location.search).get('hub')
const result = {}

const run = async () => {
  for (const [name, inline] of [['worker', false], ['inline', true]]) {
    const sdk = new WardensSDK({ hubUrl, runtime: { inline } })
    await sdk.init()
    result[name] = await sdk.runtime().call('self_test', [])
    await sdk.destroy()
  }
}

run().then(
  () => (window.__result = { ok: true, ...result }),
  err => (window.__result = { ok: false, error: `${err?.name}: ${err?.message}` })
)
