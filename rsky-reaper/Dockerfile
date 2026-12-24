# Builds rsky-reaper from the workspace. Everything is copied so a new
# workspace member or dependency never needs a Dockerfile edit; BuildKit
# cache mounts keep the registry and build artifacts between builds.
FROM rust:1-bookworm AS builder

WORKDIR /usr/src/rsky
COPY . .

ARG CARGO_BUILD_JOBS=default
RUN --mount=type=cache,id=rsky-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=rsky-reaper-target,target=/usr/src/rsky/target \
    cargo build --release --package rsky-reaper -j "$CARGO_BUILD_JOBS" && \
    cp target/release/rsky-reaper /usr/local/bin/rsky-reaper

FROM debian:bookworm-slim
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /usr/src/rsky
COPY --from=builder /usr/local/bin/rsky-reaper rsky-reaper
LABEL org.opencontainers.image.source=https://github.com/blacksky-algorithms/rsky
# Two things need a volume, and they are not alike. REAPER_DB_PATH holds the
# enrolments: a refresh token and a session key per account, which cannot be
# re-derived, so losing the file means every user must authorize the service
# again by hand and nothing will tell them so. REAPER_CLIENT_KEY_PATH holds
# the key this client authenticates with: replacing it without publishing the
# new one first ends every enrolment at once, because a server revokes any
# session whose key has left the client's published metadata. Both deserve the
# permissions that implies.
#
# Required env: REAPER_PUBLIC_URL and REAPER_CLIENT_KEY_PATH.
# `rsky-reaper --help` lists the rest.
CMD ["sh", "-c", "REAPER_BIND=${REAPER_BIND:-0.0.0.0:8080} REAPER_DB_PATH=${REAPER_DB_PATH:-/data/reaper.db} exec ./rsky-reaper"]
