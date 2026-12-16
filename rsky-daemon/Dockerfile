# Builds rsky-daemon from the workspace. Everything is copied so a new
# workspace member or dependency never needs a Dockerfile edit; BuildKit
# cache mounts keep the registry and build artifacts between builds.
FROM rust:1-bookworm AS builder

WORKDIR /usr/src/rsky
COPY . .

ARG CARGO_BUILD_JOBS=default
RUN --mount=type=cache,id=rsky-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=rsky-daemon-target,target=/usr/src/rsky/target \
    cargo build --release --package rsky-daemon -j "$CARGO_BUILD_JOBS" && \
    cp target/release/rsky-daemon /usr/local/bin/rsky-daemon

FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /usr/src/rsky
COPY --from=builder /usr/local/bin/rsky-daemon rsky-daemon
LABEL org.opencontainers.image.source=https://github.com/blacksky-algorithms/rsky
# State is one sqlite database: mount a volume at /data, or set DAEMON_DB_PATH.
# Required env: DAEMON_SERVICE_IDENTITY, DAEMON_SERVICE_SIGNING_KEY_HEX, and
# DAEMON_SPACES_URL or DAEMON_SPACE_URI. `rsky-daemon --help` lists the rest.
CMD ["sh", "-c", "DAEMON_NOTIFY_BIND=${DAEMON_NOTIFY_BIND:-0.0.0.0:8055} exec ./rsky-daemon"]
