/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_HUB_URL?: string
  readonly VITE_HUBS?: string
  readonly VITE_EXPLORER_URL?: string
  readonly VITE_GATE_URL?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}

interface Window {
  /** Written at container start by docker/webapp/runtime-config.sh, as JSON. */
  __RUNTIME_CONFIG__?: {
    HUB_URL?: string
    HUBS?: string
    EXPLORER_URL?: string
    GATE_URL?: string
  }
}
