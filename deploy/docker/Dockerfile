# syntax=docker/dockerfile:1
# Standalone multi-arch (linux/amd64, linux/arm64) Fortitude v0.8.4 Operator & Compiler Image (fort + forc)
# Zero AWS/S3 dependency required (pure-Rust SigV4 built in for optional S3 archival; no awscli).

ARG RUST_BUILDER_IMAGE=rust:1.100-bookworm
ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim

FROM ${RUST_BUILDER_IMAGE} AS builder
ARG FORT_GIT_SHA=unknown
ARG CARGO_BUILD_JOBS=2
ARG RUSTFLAGS=""
ENV FORT_GIT_SHA=${FORT_GIT_SHA}
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
ENV RUSTFLAGS=${RUSTFLAGS}
WORKDIR /src

COPY fort ./fort
COPY solid-wasm ./solid-wasm

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --manifest-path /src/fort/Cargo.toml --release -p fort-cli -p forc -j "${CARGO_BUILD_JOBS}"

FROM ${RUNTIME_BASE_IMAGE}
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 65532 --no-create-home --shell /usr/sbin/nologin fort && \
    mkdir -p /data && chown 65532:65532 /data

COPY --from=builder /src/fort/target/release/fort /usr/local/bin/fort
COPY --from=builder /src/fort/target/release/forc /usr/local/bin/forc

USER 65532:65532
VOLUME ["/data"]
EXPOSE 8545 9090 9665 9100
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8545/healthz || curl -fsS http://127.0.0.1:9090/sync/healthz || curl -fsS http://127.0.0.1:9100/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/fort"]
