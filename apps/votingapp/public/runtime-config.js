// Runtime configuration. In Docker this file is rewritten at container start by
// docker/webapp/runtime-config.sh from VOTINGAPP_HUB_URL, VOTINGAPP_HUBS and VOTINGAPP_EXPLORER_URL. For
// local development it stays empty, so .env and the built-in defaults apply.
window.__RUNTIME_CONFIG__ = window.__RUNTIME_CONFIG__ || {}
