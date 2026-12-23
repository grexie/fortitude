# syntax=docker/dockerfile:1
# Ultra-slim multi-stage build for Fortitude v0.5.0 ECS Fargate nodes (root validator & public RPC/faucet)

FROM rust:1-bookworm AS builder
ARG FORT_GIT_SHA=unknown
ENV FORT_GIT_SHA=${FORT_GIT_SHA}
WORKDIR /src

# Copy Fortitude workspace and upstream Solid dependency
COPY fort ./fort
COPY solid-wasm ./solid-wasm

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    rustup target add wasm32-wasip2 && \
    (cd /src/fort/examples/fir1-token && cargo build --target wasm32-wasip2 --release) && \
    cargo build --manifest-path /src/fort/Cargo.toml --release -p fort-cli

FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl awscli && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 65532 --no-create-home --shell /usr/sbin/nologin fort

COPY --from=builder /src/fort/target/release/fort /usr/local/bin/fort
COPY --from=builder /src/fort/examples/fir1-token/target/wasm32-wasip2/release/fir1_token.wasm /etc/fortitude/fir1_token.wasm
COPY --from=builder /src/fort/deploy/historical-certs/chain-4080 /etc/fortitude/historical-certs
RUN chmod 755 /etc/fortitude/historical-certs && chmod 644 /etc/fortitude/historical-certs/*.json

USER 65532:65532
EXPOSE 8545 9090
ENTRYPOINT ["/usr/local/bin/fort"]
