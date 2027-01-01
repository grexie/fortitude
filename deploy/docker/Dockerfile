# syntax=docker/dockerfile:1
# Standalone multi-arch (linux/amd64, linux/arm64) Fortitude v0.8.11 Operator & Compiler Image (fort + forc)
# Zero AWS/S3 dependency required (pure-Rust SigV4 built in for optional S3 archival; no awscli).
# Base images are pinned by immutable multi-arch OCI manifest digest (`NETWORK-014`).

ARG RUST_BUILDER_IMAGE=rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d
ARG RUNTIME_BASE_IMAGE=debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

FROM ${RUST_BUILDER_IMAGE} AS builder
ARG FORT_GIT_SHA=unknown
ARG SOLID_GIT_SHA=unknown
ARG CARGO_BUILD_JOBS=2
ARG RUSTFLAGS=""
ENV FORT_GIT_SHA=${FORT_GIT_SHA}
ENV SOLID_GIT_SHA=${SOLID_GIT_SHA}
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
ENV RUSTFLAGS=${RUSTFLAGS}
WORKDIR /src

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
    cargo build --manifest-path /src/fort/Cargo.toml --release --locked -p fort-cli -p forc -j "${CARGO_BUILD_JOBS}"

FROM ${RUNTIME_BASE_IMAGE}
ARG FORT_GIT_SHA=unknown
ARG SOLID_GIT_SHA=unknown
LABEL org.opencontainers.image.title="Fortitude Node & Forlica Compiler" \
      org.opencontainers.image.version="0.9.4" \
      org.opencontainers.image.revision="${FORT_GIT_SHA}" \
      com.fortitude.solid.revision="${SOLID_GIT_SHA}"

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/* && \
    useradd --uid 65532 --no-create-home --shell /usr/sbin/nologin fort && \
    mkdir -p /data /etc/fortitude/genesis && chown 65532:65532 /data

COPY --from=builder /src/fort/target/release/fort /usr/local/bin/fort
COPY --from=builder /src/fort/target/release/forc /usr/local/bin/forc
COPY --from=builder /src/fort/deploy/genesis/maranaia-v0.9.4.json /etc/fortitude/genesis/maranaia-v0.9.4.json
RUN echo "4786ca08f1e7ecac3f0a179548e2b74b3438fea53ba2cb92201b66e354b2921a  /etc/fortitude/genesis/maranaia-v0.9.4.json" | sha256sum -c - && \
    chmod 644 /etc/fortitude/genesis/maranaia-v0.9.4.json

USER 65532:65532
VOLUME ["/data"]
EXPOSE 8545 9090 9665 9100
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8545/healthz || curl -fsS http://127.0.0.1:9090/sync/healthz || curl -fsS http://127.0.0.1:9100/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/fort"]
