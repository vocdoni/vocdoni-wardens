#!/bin/sh
# Test network setup: three warden identities, the hub's registry and the trusted list. Idempotent
# (keygen keeps an existing key). Throwaway keys: never reuse this outside a test network.
set -eu

NET="${NET_DIR:-/net}"
TRUSTED="${TRUSTED_DIR:-/trusted}"

# The registry (who may connect) and the trusted list (who clients believe) have the same
# format here; they stay separate files because only the trusted list is a trust anchor.
for i in 1 2 3; do
  echo "$(warden keygen --data-dir "$NET/w$i") warden-$i"
done > "$NET/registry.txt"
cp "$NET/registry.txt" "$TRUSTED/hub.txt"
chmod 0644 "$TRUSTED/hub.txt"
echo "testnet ready"
