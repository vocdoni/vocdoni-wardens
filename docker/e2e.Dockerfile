# The SDK e2e and Playwright: docker build -f docker/e2e.Dockerfile -t wardens-e2e .
FROM rust:1.99.1-bookworm AS wasm
WORKDIR /src
# The manifest and test-hook scripts need Node 22, which bookworm lacks.
COPY --from=node:22.24.0-bookworm-slim /usr/local/bin/node /usr/local/bin/node
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates crates
COPY vendor vendor
COPY scripts scripts
RUN mkdir -p packages/wardens-sdk-js
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo install wasm-bindgen-cli --locked \
      --version "$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')"
# Both variants: the e2e helpers use the test-hooks one, the explorer under test the production one.
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    CARGO_TARGET_DIR=/src/target scripts/sdk-wasm-build.sh all

FROM node:22.24.0-bookworm-slim
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
# /e2e-out exists so the e2e-out volume mounted there starts owned by uid 10001.
# ca-certificates: wardens-cli's TLS client needs the system roots, even for plain-HTTP hubs.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && corepack enable \
    && useradd --uid 10001 --user-group --create-home wardens \
    && mkdir /e2e-out && chown wardens:wardens /e2e-out
WORKDIR /work
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps apps
COPY packages packages
COPY --from=wasm /src/packages/wardens-sdk-js/wasm packages/wardens-sdk-js/wasm
COPY --from=wasm /src/packages/wardens-sdk-js/wasm-test-hooks packages/wardens-sdk-js/wasm-test-hooks
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile \
    && pnpm --filter @vocdoni/wardens-sdk build \
    && pnpm --filter wardens-explorer exec playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/* \
    && chown -R wardens:wardens /work /ms-playwright
USER 10001
