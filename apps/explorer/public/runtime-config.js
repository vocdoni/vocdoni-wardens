// Runtime configuration. In Docker this file is rewritten at container start by
// docker/entrypoint.sh from EXPLORER_HUB_URL and EXPLORER_HUBS. For local development it stays
// empty, so .env and the built-in default apply.
window.__RUNTIME_CONFIG__ = window.__RUNTIME_CONFIG__ || {}
