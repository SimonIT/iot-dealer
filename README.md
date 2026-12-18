# IoT Dealer

Central server for the IoT CTF challenges running on [GZ::CTF](https://github.com/GZTimeWalker/GZCTF).
It manages IoT devices, challenge containers and WireGuard tunnels between them.

## Components

| Component | Description |
|-----------|-------------|
| **Dealer** (`iot-dealer`) | Web + CoAP server that registers devices, hands out tunnel addresses and relays WireGuard traffic |
| **Challenge** (`challenge/`) | Container image started by GZ::CTF per team — runs a WireGuard hub and a web UI for the players |
| **IoT Device** (`iot-device/`) | Firmware for embedded boards (Ariel OS / Embassy), connects to the dealer over CoAP and runs WASM capsules |
| **Capsules** (`capsules/`) | WebAssembly programs deployed onto the IoT devices at runtime |

## Dealer

### Environment variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DATABASE_URL` | yes | — | Path to the SQLite database, e.g. `db.sqlite` |
| `GZCTF_HOST` | yes | — | GZ::CTF API host (internal), e.g. `gzctf:8080` |
| `GZCTF_USER` | yes | — | GZ::CTF admin username |
| `GZCTF_PW` | yes | — | GZ::CTF admin password |
| `GZCTF_PUBLIC_URL` | no | same as `GZCTF_HOST` | GZ::CTF URL reachable by the challenge containers (for player login) |
| `WG_NETWORK` | no | `10.42.0.0/24` | WireGuard tunnel network; use an IPv6 prefix like `fdfd:ca7d:2333::/64` for IPv6 tunnels |
| `RELAY_PORT` | no | `51821` | UDP port the WireGuard relay listens on |
| `RELAY_HOST` | no | auto-detected | IP the IoT devices use as their WireGuard endpoint |
| `RELAY_PUBLIC_HOST` | no | — | Host the players reach the relay at (if different from what the containers see) |
| `COAP_MASTER_SECRET` | no | — | Hex-encoded pre-shared key for DTLS between dealer and challenge containers |
| `REACHABILITY_INTERVAL` | no | `30` | Seconds between device reachability checks |
| `REACHABILITY_TIMEOUT` | no | `5` | Seconds a device has to answer a reachability check |
| `ROCKET_SECRET_KEY` | no | random | 256-bit base64 key for Rocket's private cookies (sessions survive restarts with a fixed key) |

### Run locally

```sh
# Install diesel_cli for migrations (one-time)
cargo install diesel_cli --no-default-features --features sqlite

cp .env.example .env   # edit the values
cargo run
```

The web UI listens on `http://0.0.0.0:8000`, CoAP on port `5683/udp`, and the WireGuard relay on `51821/udp`.

### Docker

```sh
docker build -t iot-dealer .
docker run --rm \
  -p 8000:8000 \
  -p 5683:5683/udp \
  -p 51821:51821/udp \
  -v dealer-data:/app/data \
  -e DATABASE_URL=/app/data/db.sqlite \
  -e GZCTF_HOST=gzctf:8080 \
  -e GZCTF_USER=admin \
  -e GZCTF_PW=secret \
  -e GZCTF_PUBLIC_URL=http://ctf.example.com \
  iot-dealer
```

### Integrate into the GZ::CTF Docker Compose

Add the dealer as a service in the GZ::CTF `docker-compose.yml`. The database file should be mounted as a volume so it persists across restarts:

```yaml
services:
  # ... existing GZ::CTF services ...

  iot-dealer:
    build: ./iot-dealer          # or image: ghcr.io/...
    ports:
      - "8000:8000"              # Web UI
      - "5683:5683/udp"          # CoAP
      - "51821:51821/udp"        # WireGuard relay
    volumes:
      - dealer-db:/app/data
    environment:
      DATABASE_URL: /app/data/db.sqlite
      GZCTF_HOST: gzctf:8080                   # internal container port
      GZCTF_USER: admin
      GZCTF_PW: ${GZCTF_ADMIN_PASSWORD}       # from your .env
      GZCTF_PUBLIC_URL: http://ctf.example.com # reachable by containers
      WG_NETWORK: 10.42.0.0/24
      RELAY_PORT: 51821
      # COAP_MASTER_SECRET: <hex>              # optional, enables DTLS
    depends_on:
      - gzctf

volumes:
  dealer-db:
```

## Challenge container

The challenge image is built from `challenge/Dockerfile`. GZ::CTF starts one per team. The build context is the repository root because the challenge depends on the `types` crate:

```sh
docker build -f challenge/Dockerfile \
  --build-arg COAP_MASTER_SECRET=<hex> \
  -t iot-challenge .
```

Upload the image to a registry GZ::CTF can pull from and reference it in the challenge configuration.

### Challenge environment variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `DISTRIBUTION_HOST` | yes | — | IP/host of the dealer, so the container can reach it over CoAP |
| `COAP_MASTER_SECRET` | no | — | Same hex key as the dealer, enables DTLS |
| `WG_PORT` | no | `51820` | UDP port for the WireGuard interface |
| `WG_BACKEND` | no | auto | `kernel` (needs `NET_ADMIN`) or `userspace` (boringtun) |
| `GZCTF_URL` | no | from dealer | Override the GZ::CTF URL used for player login |

The container needs `NET_ADMIN` for kernel WireGuard; without it the userspace backend is used automatically.

## IoT device firmware

The firmware runs on microcontrollers supported by [Ariel OS](https://github.com/ariel-os/ariel-os) and is built with [laze](https://github.com/kaspar030/laze).

### Prerequisites

```sh
cargo install laze
```

The first build downloads the Ariel OS and trevm dependencies into `iot-device/build/imports/`.

### Build and flash

```sh
cd iot-device

# Build for a board (replace <board> with your target)
CONFIG_WG_PRIVATE_KEY=<base64-encoded WireGuard private key> laze build -b <board>

# Flash
CONFIG_WG_PRIVATE_KEY=<base64-encoded WireGuard private key> laze build -b <board> run
```

The device logs its WireGuard public key on boot — register it in the dealer's web UI under "Add Device".

### Device flow

1. The dealer sends a CoAP `POST /connect` with tunnel config (endpoint, addresses, peer keys).
2. The device establishes a WireGuard tunnel to the challenge container (relayed through the dealer).
3. If a WASM capsule was assigned, the dealer uploads it with `PUT /vm` and the device runs it.
4. Players inside the tunnel can reach the capsule's CoAP resources at the device's tunnel IP.

## Capsules (WASM programs)

Capsules are WebAssembly components that run on the IoT devices. They implement the `capsule` WIT world defined in `iot-device/wit/capsule.wit`.

### Build a capsule

```sh
# Prerequisites (one-time)
cargo binstall wasm-tools
rustup toolchain install nightly-2026-04-28
rustup component add rust-src --toolchain nightly-2026-04-28

# Build
capsules/build.sh capsules/example     # -> capsules/example/example.cwasm
```

Requires trevm in `iot-device/build/imports/trevm` (downloaded by the first `laze build` in `iot-device/`).

### Create a new capsule

Copy `capsules/example/`, rename the package in its `Cargo.toml`, and edit `src/app.rs`. The `src/lib.rs` glue should not need changes.

### Deploy

Upload the `.cwasm` file on the dealer's web UI at `/add-payload` and assign it to a challenge. The dealer sends it to the devices when a container starts.

## Project structure

```
├── src/                    Dealer sources
│   ├── main.rs             Entry point, GZ::CTF login, migration, background tasks
│   ├── coap_server/        CoAP endpoints (device registration, container up/down)
│   ├── relay.rs            WireGuard relay (demuxes one UDP port to devices + players)
│   ├── web_server/         Rocket web UI (devices, challenges, containers, payloads)
│   └── reachability.rs     Periodic device health checks
├── challenge/              Challenge container (per-team)
│   ├── src/                WireGuard hub, CoAP client, player login
│   └── Dockerfile
├── iot-device/             Embedded firmware (Ariel OS + laze)
│   ├── src/                WireGuard client, CoAP server, WASM VM
│   └── wit/capsule.wit     WIT interface for capsules
├── capsules/               WASM capsule programs
│   ├── build.sh            Build script
│   └── example/            Example capsule
├── types/                  Shared types crate (models, schema, serialization)
├── migrations/             Diesel SQLite migrations
├── templates/              Tera HTML templates (dealer web UI)
└── Dockerfile              Dealer container image
```
