FROM lukemathwalker/cargo-chef:latest-rust-1 AS chef
WORKDIR /app

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY . .
RUN cargo build --release --package challenge --bin challenge

# Same Debian release as the cargo-chef builder, so the glibc-linked binary runs.
FROM debian:trixie-slim
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iproute2 wireguard-tools \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/challenge /app/rocket_app
# template_root() resolves to CARGO_MANIFEST_DIR (/app/challenge) at compile time
COPY challenge/templates /app/challenge/templates
COPY Rocket.toml* /app/

# Web server (TCP) and WireGuard (UDP) share the port number, see DEFAULT_WG_PORT in main.rs.
ARG PORT=51820
ARG BIND_ADDRESS=0.0.0.0

ENV ROCKET_ADDRESS=${BIND_ADDRESS}
ENV ROCKET_PORT=${PORT}
ENV WG_PORT=${PORT}
ENV ROCKET_PROFILE=release
ENV DISTRIBUTION_HOST=iot-dealer

# DTLS pre-shared key: a shared master secret from which per-container keys are derived via HKDF.
# Override at build time: docker build --build-arg COAP_MASTER_SECRET=<hex>
ARG COAP_MASTER_SECRET
ENV COAP_MASTER_SECRET=${COAP_MASTER_SECRET}

# With NET_ADMIN a kernel interface is managed through `ip` and `wg`, without it the userspace
# boringtun hub is used. WG_BACKEND=kernel|userspace overrides the detection.
EXPOSE ${PORT}/tcp
EXPOSE ${PORT}/udp

CMD ["./rocket_app"]
