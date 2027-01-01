# syntax=docker/dockerfile:1
# Ultra-slim multi-stage build for Fortitude v0.8.11 ECS Fargate & standalone nodes (BFT validator & public RPC/faucet)
# Pure-Rust HTTPS SigV4 replaces `awscli` completely (zero Python/CLI subprocess bloat).
# Base images are pinned by immutable multi-arch OCI manifest digest (`[NODE-M08]`, `NETWORK-014`).
# Builds standalone directly from the public `fort` repository (fetches pinned `grexie/solid` commit via Cargo).

ARG RUST_BUILDER_IMAGE=rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

FROM ${RUST_BUILDER_IMAGE} AS builder
ARG FORT_GIT_SHA=unknown
ARG SOLID_GIT_SHA=unknown
ARG CARGO_BUILD_JOBS=2
ENV FORT_GIT_SHA=${FORT_GIT_SHA}
ENV SOLID_GIT_SHA=${SOLID_GIT_SHA}
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
WORKDIR /src

# Copy standalone Fortitude workspace (public grexie/solid rev is pinned in Cargo.toml & Cargo.lock)
COPY . ./fort

# NETWORK-003: Enforce pinned public grexie/solid revision in Cargo.toml & optional build-arg
RUN PINNED=$(sed -n 's/.*"solid_revision"[[:space:]]*:[[:space:]]*"\([0-9a-f]\{40\}\)".*/\1/p' /src/fort/release.json) && \
    test -n "${PINNED}" && \
    grep -q "https://github.com/grexie/solid.git.*${PINNED}" /src/fort/Cargo.toml && \
    if [ "${SOLID_GIT_SHA}" != "unknown" ]; then \
      test "${SOLID_GIT_SHA}" = "${PINNED}"; \
    fi

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    rustup target add wasm32-wasip2 && \
    (cd /src/fort/examples/fir1-token && cargo build --target wasm32-wasip2 --release --locked) && \
    cargo build --manifest-path /src/fort/Cargo.toml --release --locked -p fort-cli -p forc -j "${CARGO_BUILD_JOBS}"

FROM ${RUNTIME_BASE_IMAGE}
ARG FORT_GIT_SHA=unknown
ARG SOLID_GIT_SHA=unknown
LABEL org.opencontainers.image.title="Fortitude ECS Fargate Node" \
      org.opencontainers.image.version="0.9.3" \
      org.opencontainers.image.revision="${FORT_GIT_SHA}" \
      com.fortitude.solid.revision="${SOLID_GIT_SHA}"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 65532 --no-create-home --shell /usr/sbin/nologin fort

COPY --from=builder /src/fort/target/release/fort /usr/local/bin/fort
COPY --from=builder /src/fort/target/release/forc /usr/local/bin/forc
COPY --from=builder /src/fort/examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm /etc/fortitude/fir1_token.wasm
COPY --from=builder /src/fort/deploy/historical-certs/chain-4080 /etc/fortitude/historical-certs
COPY --from=builder /src/fort/deploy/genesis/maranaia-v0.8.10.json /etc/fortitude/genesis/maranaia-v0.8.10.json
RUN mkdir -p /data && chown 65532:65532 /data && \
    chmod 755 /etc/fortitude /etc/fortitude/historical-certs /etc/fortitude/genesis && \
    echo "0830e04474f014f9ab18707a68437f0cf46c794791b57abba6a48f5d09f0c652  /etc/fortitude/genesis/maranaia-v0.8.10.json" | sha256sum -c - && \
    chmod 644 /etc/fortitude/fir1_token.wasm /etc/fortitude/historical-certs/*.json /etc/fortitude/genesis/*.json

USER 65532:65532
EXPOSE 8545 9090 9665 9100
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8545/healthz || curl -fsS http://127.0.0.1:9090/sync/healthz || curl -fsS http://127.0.0.1:9100/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/fort"]
