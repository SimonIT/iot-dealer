FROM lukemathwalker/cargo-chef:latest-rust-1 AS chef
WORKDIR /app

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY . .
RUN cargo build --release --bin iot-dealer

# Same Debian release as the cargo-chef builder, so the glibc-linked binary runs.
FROM debian:trixie-slim
WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/iot-dealer /app/rocket_app
COPY templates /app/templates
COPY Rocket.toml* /app/

ENV ROCKET_ADDRESS=0.0.0.0
ENV ROCKET_PORT=8000
ENV ROCKET_PROFILE=release
ENV DATABASE_URL=/app/db.sqlite

# Webserver
EXPOSE 8000
# CoAP
EXPOSE 5683/udp

ENV RELAY_PORT=51821
EXPOSE ${RELAY_PORT}/udp

# DTLS pre-shared key: must match the challenge image's COAP_MASTER_SECRET.
ARG COAP_MASTER_SECRET
ENV COAP_MASTER_SECRET=${COAP_MASTER_SECRET}

# The IoT devices are checked for reachability every REACHABILITY_INTERVAL seconds (default 30),
# each having REACHABILITY_TIMEOUT seconds (default 5) to answer.

CMD ["./rocket_app"]
