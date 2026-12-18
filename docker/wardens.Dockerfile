# Every Rust binary in one image: docker build -f docker/wardens.Dockerfile -t wardens .
FROM rust:1.99.1-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target,sharing=locked \
    cargo build --release --locked -p wardens-hub -p wardens-node -p wardens-verified -p wardens-cli -p wardens-gate \
      --features wardens-verified/parallel \
    && mkdir /out \
    && for b in wardens-hub warden wardens-hub-verified warden-verified wardens-cli wardens-gate; do \
         cp target/release/$b /out/; \
       done \
    && scripts/no-test-hooks.sh /out/*

FROM debian:bookworm-slim
# curl is the compose healthchecks' probe.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin wardens \
    && mkdir -p /data /net /trusted /policies /outbox \
    && chown wardens:wardens /data /net /trusted /policies /outbox \
    && chmod 0700 /data
COPY --from=build /out/ /usr/local/bin/
COPY docker/init/testnet-init.sh /usr/local/bin/testnet-init
# Named volumes mounted on these paths start owned by uid 10001, which the hub and warden require.
USER 10001
WORKDIR /data
