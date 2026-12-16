/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_HUB_URL?: string
  readonly VITE_HUBS?: string
  readonly VITE_VERIFY_PKG_URL?: string
  readonly VITE_API_MOCK?: string
  readonly VITE_VERIFY_MOCK?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}

interface Window {
  /** Written at container start by docker/entrypoint.sh, as JSON. */
  __RUNTIME_CONFIG__?: {
    HUB_URL?: string
    HUBS?: string
  }
}
