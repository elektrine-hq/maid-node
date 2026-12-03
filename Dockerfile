# syntax=docker/dockerfile:1

ARG RUST_IMAGE="rust:1.99.1-bookworm@sha256:e6f2cff35d0f309acf8433b4f05878ed77092602c5065cc81801177da0bb3a9c"
ARG DEBIAN_IMAGE="debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc"
ARG SOURCE_DATE_EPOCH=0

FROM ${RUST_IMAGE} AS builder
ARG SOURCE_DATE_EPOCH=0
WORKDIR /build

ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    CARGO_INCREMENTAL=0 \
    RUSTFLAGS="--remap-path-prefix=/build=/src --remap-path-prefix=/usr/local/cargo=/cargo"

COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/

RUN find src -type f -exec touch -d "@${SOURCE_DATE_EPOCH}" {} + \
 && cargo build --locked --release --bin maid-node

FROM scratch AS export
COPY --from=builder /build/target/release/maid-node /usr/local/bin/maid-node

FROM ${DEBIAN_IMAGE} AS runtime
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates \
      iproute2 \
      iptables \
      procps \
      wireguard-tools \
 && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/maid-node /usr/local/bin/maid-node
ENTRYPOINT ["/usr/local/bin/maid-node"]
