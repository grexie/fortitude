# syntax=docker/dockerfile:1
# Ultra-slim multi-stage build for Fortitude v0.8.0 ECS Fargate & standalone nodes (BFT validator & public RPC/faucet)
# Pure-Rust HTTPS SigV4 replaces `awscli` completely (zero Python/CLI subprocess bloat).
# Release CI MUST pass pinned immutable digests via --build-arg RUST_BUILDER_IMAGE=... and RUNTIME_BASE_IMAGE=... (`[NODE-M08]`).

ARG RUST_BUILDER_IMAGE=rust:1.100-bookworm
ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim

FROM ${RUST_BUILDER_IMAGE} AS builder
ARG FORT_GIT_SHA=unknown
ARG CARGO_BUILD_JOBS=2
ENV FORT_GIT_SHA=${FORT_GIT_SHA}
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
WORKDIR /src

# Copy Fortitude workspace and upstream Solid dependency
COPY fort ./fort
COPY solid-wasm ./solid-wasm

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    rustup target add wasm32-wasip2 && \
    (cd /src/fort/examples/fir1-token && cargo build --target wasm32-wasip2 --release) && \
    cargo build --manifest-path /src/fort/Cargo.toml --release -p fort-cli -j "${CARGO_BUILD_JOBS}"

FROM ${RUNTIME_BASE_IMAGE}
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 65532 --no-create-home --shell /usr/sbin/nologin fort

COPY --from=builder /src/fort/target/release/fort /usr/local/bin/fort
COPY --from=builder /src/fort/examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm /etc/fortitude/fir1_token.wasm
COPY --from=builder /src/fort/deploy/historical-certs/chain-4080 /etc/fortitude/historical-certs
RUN mkdir -p /data && chown 65532:65532 /data && \
    chmod 755 /etc/fortitude /etc/fortitude/historical-certs && \
    chmod 644 /etc/fortitude/fir1_token.wasm /etc/fortitude/historical-certs/*.json

USER 65532:65532
EXPOSE 8545 9090 9665 9100
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/fort"]
