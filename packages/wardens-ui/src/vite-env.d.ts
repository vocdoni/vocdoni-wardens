/// <reference types="vite/client" />

// What `config/hubs.ts` reads; each app declares the same, plus its own.
interface ImportMetaEnv {
  readonly VITE_HUB_URL?: string
  readonly VITE_HUBS?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}

interface Window {
  /** Written at container start by the image's runtime-config script, as JSON. */
  __RUNTIME_CONFIG__?: {
    HUB_URL?: string
    HUBS?: string
  }
}
