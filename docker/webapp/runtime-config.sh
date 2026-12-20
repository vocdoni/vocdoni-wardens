#!/bin/sh
# Rewrites runtime-config.js on every container start from the app's <APP>_* variables (see the
# app's README, Configuration), so one image can be pointed at other hubs without a rebuild.
set -eu

ROOT="${NGINX_HTML_ROOT:-/usr/share/nginx/html}"

# The keys each app reads from window.__RUNTIME_CONFIG__; WEBAPP is set by docker/webapp.Dockerfile.
case "${WEBAPP:-}" in
  explorer) KEYS='HUB_URL HUBS' ;;
  votingapp) KEYS='HUB_URL HUBS EXPLORER_URL GATE_URL' ;;
  *) echo "runtime-config: unknown WEBAPP '${WEBAPP:-}'" >&2; exit 1 ;;
esac
PREFIX=$(printf '%s' "$WEBAPP" | tr 'a-z' 'A-Z')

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

CONFIG=''
for key in $KEYS; do
  eval "raw=\${${PREFIX}_${key}:-}"
  value="$(json_string "$raw")"
  # An empty value gives no sed output line; it is still an empty JSON string.
  [ -n "$value" ] || value='""'
  CONFIG="${CONFIG:+$CONFIG,}\"$key\":$value"
done
printf 'window.__RUNTIME_CONFIG__ = {%s}\n' "$CONFIG" > "${ROOT}/runtime-config.js"

# The Content-Security-Policy every response carries (default.conf includes the file). A reader
# may pick any https hub; plain-http origins are allowed only as configured (a test network).
# Only scheme, host and port are taken from a value, so it cannot add a source or directive.
CONNECT="'self' https:"
for key in HUB_URL HUBS GATE_URL; do
  eval "raw=\${${PREFIX}_${key}:-}"
  for origin in $(printf '%s' "$raw" | grep -oE 'http://[A-Za-z0-9.-]+(:[0-9]+)?' || true); do
    case " $CONNECT " in *" $origin "*) ;; *) CONNECT="$CONNECT $origin" ;; esac
  done
done
CSP="default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'"
CSP="$CSP; img-src 'self' data: blob:; font-src 'self' data:; connect-src $CONNECT"
CSP="$CSP; worker-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'self'"
CSP="$CSP; form-action 'self'"
printf 'add_header Content-Security-Policy "%s" always;\n' "$CSP" > "${NGINX_CSP_FILE:-/etc/nginx/csp.conf}"

# <APP>_TRUSTED_LIST_<NAME> holds a trusted-wardens list, served at /trusted/<name>.txt, for
# hosts without a shared volume (the compose testnet mounts /trusted instead).
env | sed -n "s/^${PREFIX}_TRUSTED_LIST_\([A-Za-z0-9_]*\)=.*/\1/p" | while read -r name; do
  file="/trusted/$(printf '%s' "$name" | tr 'A-Z_' 'a-z-').txt"
  eval "printf '%s\n' \"\$${PREFIX}_TRUSTED_LIST_$name\"" > "$file"
  echo "trusted list written: $file"
done

printf 'runtime-config.js written for %s: {%s}\n' "$WEBAPP" "$CONFIG"
