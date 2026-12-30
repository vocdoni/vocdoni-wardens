import { ExplorerApi } from '@vocdoni/wardens-sdk'

// Only the JSON client: the build must carry no wasm glue.
window.__api = new ExplorerApi({ hubUrl: 'http://hub.test' })
