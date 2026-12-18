#!/usr/bin/env bash
# The dockerized end-to-end test: builds the four images, starts the test network, runs the SDK
# e2e (packages/wardens-sdk-js/test/e2e), the explorer's Playwright suite in strict mode, the SDK
# e2e of the gate's three access modes (reading its outbox read-only), the voting app's Playwright
# suite (one vote per access mode) and the explorer's project on those votes, and removes the
# network and its volumes. Exits with the first failing step's status.
#
#   EXPLORER_PORT, STOCK_HUB_PORT, VERIFIED_HUB_PORT, VOTINGAPP_PORT, GATE_PORT
#                   host ports (default 8080, 8700, 8701, 8090, 8095)
#   E2E_OUT_DIR     where the results, the Playwright report and, on failure, the logs are copied
#                   (default ./e2e-out)
#   E2E_CACHE=gha   build with the GitHub Actions cache (CI)
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wardens-e2e}
export WARDENS_IMAGE=${WARDENS_IMAGE:-wardens}
export EXPLORER_IMAGE=${EXPLORER_IMAGE:-wardens-explorer}
export VOTINGAPP_IMAGE=${VOTINGAPP_IMAGE:-wardens-votingapp}
export E2E_IMAGE=${E2E_IMAGE:-wardens-e2e}
out=${E2E_OUT_DIR:-$root/e2e-out}
compose=(docker compose -f docker/compose.testnet.yml)
e2e=("${compose[@]}" --profile e2e)

step() { # name command...
  local name=$1 start=$SECONDS status=0
  shift
  echo "==> $name"
  "$@" || status=$?
  echo "<== $name: $((SECONDS - start)) s, exit $status"
  return "$status"
}

build() { # dockerfile-name image [app, for webapp]
  local scope=${3:-$1} args=() cache=()
  [ -z "${3:-}" ] || args=(--build-arg "APP=$3")
  if [ "${E2E_CACHE:-}" = gha ]; then
    cache=(--cache-from "type=gha,scope=$scope" --cache-to "type=gha,mode=max,scope=$scope")
  fi
  docker buildx build --load "${cache[@]}" "${args[@]}" -f "docker/$1.Dockerfile" -t "$2" .
}

finish() {
  local status=$?
  set +e
  mkdir -p "$out"
  # The results live in the e2e-out volume, which the e2e image (uid 10001) can read.
  if docker volume inspect "${COMPOSE_PROJECT_NAME}_e2e-out" >/dev/null 2>&1; then
    docker run --rm -v "${COMPOSE_PROJECT_NAME}_e2e-out:/e2e-out:ro" --entrypoint tar "$E2E_IMAGE" \
      -C /e2e-out -cf - . | tar -xf - -C "$out"
  fi
  if [ "$status" -ne 0 ]; then
    "${e2e[@]}" logs --no-color --timestamps >"$out/compose.log" 2>&1
    echo "e2e failed (exit $status); last log lines (all in $out/compose.log):"
    tail -n 150 "$out/compose.log"
  fi
  "${e2e[@]}" down -v --remove-orphans >/dev/null 2>&1
  echo "e2e: exit $status after $SECONDS s; results in $out"
  exit "$status"
}

"${e2e[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
trap finish EXIT

step "build $WARDENS_IMAGE" build wardens "$WARDENS_IMAGE"
step "build $EXPLORER_IMAGE" build webapp "$EXPLORER_IMAGE" explorer
step "build $VOTINGAPP_IMAGE" build webapp "$VOTINGAPP_IMAGE" votingapp
step "build $E2E_IMAGE" build e2e "$E2E_IMAGE"
step "test network up" "${compose[@]}" up -d --wait --no-build
step "sdk e2e" "${e2e[@]}" run --rm -T e2e-check
step "explorer playwright (strict)" "${e2e[@]}" run --rm -T e2e-explorer
step "sdk e2e of the gate" "${e2e[@]}" run --rm -T e2e-gate
step "votingapp playwright (strict)" "${e2e[@]}" run --rm -T e2e-votingapp
step "explorer playwright, described elections" "${e2e[@]}" run --rm -T e2e-explorer-described
