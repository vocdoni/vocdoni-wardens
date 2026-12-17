#!/bin/sh
# Test network setup: six warden identities, a registry and a trusted list per hub. Idempotent
# (keygen keeps an existing key). Throwaway keys: never reuse this outside a test network.
set -eu

NET="${NET_DIR:-/net}"
TRUSTED="${TRUSTED_DIR:-/trusted}"

keys() { # first last
  for i in $(seq "$1" "$2"); do
    echo "$(warden keygen --data-dir "$NET/w$i") warden-$i"
  done
}

# The registry (who may connect) and the trusted list (who clients believe) have the same
# format here; they stay separate files because only the trusted list is a trust anchor.
keys 1 3 > "$NET/registry-stock.txt"
keys 4 6 > "$NET/registry-verified.txt"
cp "$NET/registry-stock.txt" "$TRUSTED/stock.txt"
cp "$NET/registry-verified.txt" "$TRUSTED/verified.txt"
chmod 0644 "$TRUSTED"/*.txt
echo "testnet ready"
