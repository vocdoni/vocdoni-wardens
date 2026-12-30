# A web app of apps/, served by nginx. APP is its directory name, explorer or votingapp:
#   docker build -f docker/webapp.Dockerfile --build-arg APP=explorer -t wardens-explorer .
# Only the app build and the last stage read APP, so the two apps' builds share everything before.
FROM rust:1.99.1-bookworm AS wasm
WORKDIR /src
# The manifest and test-hook scripts need Node 22, which bookworm lacks.
COPY --from=node:22.24.0-bookworm-slim /usr/local/bin/node /usr/local/bin/node
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates crates
COPY vendor vendor
COPY scripts scripts
RUN mkdir -p packages/wardens-sdk-js
# wasm-bindgen-cli must match the lockfile's wasm-bindgen exactly (the script checks).
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo install wasm-bindgen-cli --locked \
      --version "$(grep -A1 '^name = "wasm-bindgen"$' Cargo.lock | sed -n 's/version = "\(.*\)"/\1/p')"
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,target=/src/target,sharing=locked \
    CARGO_TARGET_DIR=/src/target scripts/sdk-wasm-build.sh production \
    && scripts/no-test-hooks.sh packages/wardens-sdk-js/wasm/wardens_sdk_wasm_bg.wasm

FROM node:22.24.0-alpine AS web
WORKDIR /src
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps apps
COPY packages packages
COPY --from=wasm /src/packages/wardens-sdk-js/wasm packages/wardens-sdk-js/wasm
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile
RUN pnpm --filter @vocdoni/wardens-sdk build
# Declared here: a RUN after an ARG misses the cache when its value changes.
ARG APP
# The wasm comes from the stage above; build:app is the app's build without it.
RUN test -f "apps/${APP:?build arg APP is required}/package.json" && pnpm --filter "./apps/${APP}" build:app

FROM nginxinc/nginx-unprivileged:1.31.7-alpine
ARG APP
# Tells docker/webapp/runtime-config.sh which app's variables to read.
ENV WEBAPP=${APP}
USER root
# The unprivileged base listens on 8080; the entrypoint rewrites runtime-config.js as uid 101.
RUN rm -f /etc/nginx/conf.d/default.conf
COPY docker/webapp/default.conf /etc/nginx/conf.d/default.conf
RUN sed -i 's/listen 80;/listen 8080;/' /etc/nginx/conf.d/default.conf \
    && grep -q 'listen 8080;' /etc/nginx/conf.d/default.conf \
    && touch /etc/nginx/csp.conf && chown 101:101 /etc/nginx/csp.conf
COPY --from=web /src/apps/${APP}/dist /usr/share/nginx/html
COPY docker/webapp/runtime-config.sh /docker-entrypoint.d/40-runtime-config.sh
# Mounted at /trusted (served at /trusted/*.txt); owned by 10001 so the testnet init, which also
# mounts it, can write when this image seeds the volume.
RUN ln -s /trusted /usr/share/nginx/html/trusted \
    && mkdir /trusted \
    && chown -R 101:101 /usr/share/nginx/html && chown 10001:10001 /trusted && chmod 1777 /trusted \
    && chmod +x /docker-entrypoint.d/40-runtime-config.sh
USER 101
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --start-period=2s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
