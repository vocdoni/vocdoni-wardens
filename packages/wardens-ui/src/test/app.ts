import { storageKeys, type AppConfig } from '../app'

export const TEST_APP: AppConfig = { storagePrefix: 'wardens-test', noun: 'explorer', pollMs: 10_000 }
export const TEST_KEYS = storageKeys(TEST_APP.storagePrefix)
