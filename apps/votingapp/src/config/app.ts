import type { AppConfig } from '@vocdoni/wardens-ui'
import { POLL_MS } from '~api/hooks'

export const APP: AppConfig = { storagePrefix: 'wardens-votingapp', noun: 'app', pollMs: POLL_MS }
