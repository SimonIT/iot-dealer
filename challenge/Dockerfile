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

FROM linuxserver/wireguard:latest
WORKDIR /app

RUN apk add --no-cache ca-certificates

COPY --from=builder /app/target/release/challenge /app/rocket_app
COPY Rocket.toml* /app/

ENV ROCKET_ADDRESS=0.0.0.0
ENV ROCKET_PORT=51820
ENV ROCKET_PROFILE=release
ENV DATABASE_URL=/app/db.sqlite

# TCP Webserver and UDP WireGuard
EXPOSE 51820

CMD ["./rocket_app"]
