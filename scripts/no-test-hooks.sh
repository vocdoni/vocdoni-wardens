#!/usr/bin/env bash
# Shipped artifacts carry no test hooks: the release binaries (hook names in `strings`) and the
# production .wasm (no `envelope_ciphertexts` export or string). With no arguments it checks the
# six release binaries under $CARGO_TARGET_DIR/release and, when built, the production .wasm of
# packages/wardens-sdk-js/wasm/. Arguments are files: `*.wasm` get the wasm check, others the
# binary check. Usage: scripts/no-test-hooks.sh [file...]
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
target=${CARGO_TARGET_DIR:-$root/target}

# Names that exist only behind the crates' `test-hooks` features.
bin_hooks='AfterCustodyOffer|AfterPackagesStored|tamper_partial|ignore_ceremony|capture_seed|skip_admission|open_delay|reopen_chunk_read|AfterFreezeReadys|AfterQueueSweep|alter_offered_ct|alter_offered_cd|tamper_catch_up_cts|skip_ct_check|hold_purge|hold_partial_grace|EnqueueAfterBody|ReadmitAfterLog|slow_vacuum_step|migration_delay|checkpoint_delay'
wasm_hooks='envelope_ciphertexts'

if [ "$#" -gt 0 ]; then
  files=("$@")
else
  files=()
  for b in wardens-hub warden wardens-sim wardens-hub-verified warden-verified wardens-cli; do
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
