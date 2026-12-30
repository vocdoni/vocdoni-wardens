#!/usr/bin/env bash
# Shipped artifacts carry no test hooks: the release binaries (hook names in `strings`) and the
# production .wasm (no `envelope_ciphertexts` export or string). With no arguments it checks the
# five release binaries under $CARGO_TARGET_DIR/release and, when built, the production .wasm of
# packages/wardens-sdk-js/wasm/. Arguments are files: `*.wasm` get the wasm check, others the
# binary check. The test proof checker's domain string counts as a hook.
# Usage: scripts/no-test-hooks.sh [file...]
#        scripts/no-test-hooks.sh --self-test   (CI: builds a hub with the hooks on, must be flagged)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}

if [ "${1:-}" = "--self-test" ]; then
  # A separate target dir keeps the release artifacts the normal check reads untouched.
  st=${SELF_TEST_TARGET_DIR:-$target/no-test-hooks-selftest}
  # Extra features (for example the test proof checker's) can be added through SELF_TEST_FEATURES.
  feats=${SELF_TEST_FEATURES:-wardens-hub/test-hooks,wardens-node/test-hooks}
  CARGO_TARGET_DIR=$st cargo build --release --locked -p wardens-daemons --features "$feats"
  if "$0" "$st/release/wardens-hub" "$st/release/warden"; then
    echo "self-test failed: the check passed a build with test hooks on" >&2
    exit 1
  fi
  echo "self-test ok: the check flags a build with test hooks on"
  exit 0
fi

# Names that exist only behind the crates' `test-hooks` features.
bin_hooks='AfterCustodyOffer|AfterPackagesStored|tamper_partial|ignore_ceremony|capture_seed|skip_admission|open_delay|reopen_chunk_read|AfterFreezeReadys|AfterQueueSweep|alter_offered_ct|alter_offered_cd|tamper_catch_up_cts|skip_ct_check|hold_purge|wardens-test-proof-not-for-release|EnqueueAfterBody|ReadmitAfterLog|slow_vacuum_step|migration_delay|checkpoint_delay|AfterBodyTmp|AfterBodyRename|AfterBodyCommit|bodies_override|free_bytes_override'
wasm_hooks='envelope_ciphertexts'

if [ "$#" -gt 0 ]; then
  files=("$@")
else
  files=()
  for b in wardens-hub warden wardens-sim wardens-cli wardens-gate; do
    files+=("$target/release/$b")
  done
  prod="$root/packages/wardens-sdk-js/wasm/wardens_sdk_wasm_bg.wasm"
  if [ -f "$prod" ]; then files+=("$prod"); fi
fi

fail=0
for f in "${files[@]}"; do
  if [ ! -f "$f" ]; then
    echo "$f: missing" >&2
    fail=1
    continue
  fi
  case "$f" in
    *.wasm)
      # The export section is what the loader can call; the string scan also catches a hook left in.
      n=$(node -e '
        const m = new WebAssembly.Module(require("fs").readFileSync(process.argv[1]));
        console.log(WebAssembly.Module.exports(m).filter(e => e.name.includes(process.argv[2])).length);
      ' "$f" "$wasm_hooks")
      s=$(strings "$f" | grep -cE "$wasm_hooks" || true)
      echo "$f: $n exports, $s strings"
      [ "$n" -eq 0 ] && [ "$s" -eq 0 ] || fail=1
      ;;
    *)
      n=$(strings "$f" | grep -cE "$bin_hooks" || true)
      echo "$f: $n"
      [ "$n" -eq 0 ] || fail=1
      ;;
  esac
done
exit "$fail"
