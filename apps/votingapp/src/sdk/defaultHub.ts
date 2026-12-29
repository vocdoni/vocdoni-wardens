import { defaultHubUrl, readHubSources, storageKeys } from '@vocdoni/wardens-ui'
import { APP } from '~config/app'

/** The hub this site opens on when the reader chose none: links to it need no `?hub=`. */
export const defaultHub = (): string => defaultHubUrl(readHubSources(storageKeys(APP.storagePrefix).hub))
