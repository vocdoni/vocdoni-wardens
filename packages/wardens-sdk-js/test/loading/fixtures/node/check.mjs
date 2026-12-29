// Node ESM and CommonJS entries: init(), the self test in both modes, then a corrupted wasm.
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const [kind, hubUrl] = process.argv.slice(2)
const require = createRequire(import.meta.url)
const sdk = kind === 'cjs' ? require('@vocdoni/wardens-sdk') : await import('@vocdoni/wardens-sdk')

const result = {}
for (const [name, inline] of [['worker', false], ['inline', true]]) {
  const s = new sdk.WardensSDK({ hubUrl, runtime: { inline } })
  await s.init()
  result[name] = await s.runtime().call('self_test', [])
  await s.destroy()
}

// One flipped byte: the pinned sha256 must refuse it before anything compiles.
const bytes = readFileSync(require.resolve('@vocdoni/wardens-sdk/wasm'))
bytes[bytes.length >> 1] ^= 1
const dir = join(dirname(fileURLToPath(import.meta.url)), 'tmp')
mkdirSync(dir, { recursive: true })
const bad = join(dir, 'corrupt.wasm')
writeFileSync(bad, bytes)
const runtime = sdk.createRuntime({ wasm: bad })
const err = await runtime.call('self_test', []).then(() => null, e => e)
result.corrupt = err ? `${err.name}:${err.reason}` : 'accepted'
await runtime.destroy()
console.log(JSON.stringify(result))
