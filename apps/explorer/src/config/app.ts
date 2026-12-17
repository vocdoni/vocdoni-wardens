import type { AppConfig } from '@vocdoni/wardens-ui'
import { POLL_MS } from '~api/hooks'

export const APP: AppConfig = { storagePrefix: 'wardens-explorer', noun: 'explorer', pollMs: POLL_MS }
