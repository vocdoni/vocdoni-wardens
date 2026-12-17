#!/bin/sh
# Rewrites runtime-config.js on every container start from VOTINGAPP_HUB_URL, VOTINGAPP_HUBS and
# VOTINGAPP_EXPLORER_URL (see ../README.md, Configuration), so one image serves any network.
set -eu

ROOT="${NGINX_HTML_ROOT:-/usr/share/nginx/html}"

# Prints its argument as a JSON string. Values are data, never code: quotes and backslashes are
# escaped, control characters dropped, and `<`, `>`, `&` written as \u escapes.
json_string() {
  printf '%s' "$1" | tr -d '\000-\037\177' | sed \
    -e 's/\\/\\\\/g' \
    -e 's/"/\\"/g' \
    -e 's/</\\u003c/g' \
    -e 's/>/\\u003e/g' \
    -e 's/&/\\u0026/g' \
    -e 's/^/"/' \
    -e 's/$/"/'
}

HUB_URL="$(json_string "${VOTINGAPP_HUB_URL:-}")"
HUBS="$(json_string "${VOTINGAPP_HUBS:-}")"
EXPLORER_URL="$(json_string "${VOTINGAPP_EXPLORER_URL:-}")"
# An empty value gives no sed output line; it is still an empty JSON string.
[ -n "$HUB_URL" ] || HUB_URL='""'
[ -n "$HUBS" ] || HUBS='""'
[ -n "$EXPLORER_URL" ] || EXPLORER_URL='""'

printf 'window.__RUNTIME_CONFIG__ = {"HUB_URL":%s,"HUBS":%s,"EXPLORER_URL":%s}\n' \
  "$HUB_URL" "$HUBS" "$EXPLORER_URL" > "${ROOT}/runtime-config.js"

# VOTINGAPP_TRUSTED_LIST_<NAME> holds a trusted-wardens list, served at /trusted/<name>.txt, for
# hosts without a shared volume (the compose testnet mounts /trusted instead).
env | sed -n 's/^VOTINGAPP_TRUSTED_LIST_\([A-Za-z0-9_]*\)=.*/\1/p' | while read -r name; do
  file="/trusted/$(printf '%s' "$name" | tr 'A-Z_' 'a-z-').txt"
  eval "printf '%s\n' \"\$VOTINGAPP_TRUSTED_LIST_$name\"" > "$file"
  echo "trusted list written: $file"
done

echo "runtime-config.js written: hub=${VOTINGAPP_HUB_URL:-<default>} presets=${VOTINGAPP_HUBS:-<none>} explorer=${VOTINGAPP_EXPLORER_URL:-<default>}"
