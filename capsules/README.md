# Capsules

WebAssembly programs that run on the IoT devices and talk CoAP through the WireGuard tunnel. A
capsule implements the `capsule` world of [`iot-device/wit/capsule.wit`](../iot-device/wit/capsule.wit):

- it serves CoAP resources to everyone in the tunnel (players, the challenge container and the other
  devices),
- it can send CoAP requests to the capsules of the other devices of its challenge
  (`host::send_request`, responses arrive in `on_response`),
- `tick` is called every second, so it can act without being asked,
- `host::devices()` lists the tunnel addresses of all devices of the challenge, the same on every
  device; `host::own_address()` is its own; `host::log()` writes to the device's log.

Device-to-device traffic goes through the challenge container's WireGuard hub, like a player's.

## New capsule

Copy `example/`, rename the package in `Cargo.toml`, and edit `src/app.rs`. `src/lib.rs` is glue
that should not need changes. The example pings all other devices every 10 seconds and shows their
replies at `/status`.

Limits: one CoAP message per request and response (no block-wise), path plus payload at most 1024
bytes, at most 4 requests waiting, 5 s until a request times out (lost datagrams aren't
retransmitted). Requests are sent one after the other. A capsule that traps is stopped.

Keep the program small: the device holds it in RAM next to Wi-Fi, WireGuard and wasmtime, and an
88 KB program already failed to upload to an ESP32-C6. `format!`/`write!` with arguments, `{:?}`
(`Debug`) and collections like `BTreeMap` add the most; the example builds text with a small
`Text` helper instead and is about 50 KB. Whether the program uploaded, started or crashed is shown
on the dealer's container page.

## Build

    capsules/build.sh capsules/example            # -> capsules/example/example.cwasm

Needs `wasm-tools` (`cargo binstall wasm-tools`), the `nightly-2026-04-28` toolchain with
`rust-src`, and trevm in `iot-device/build/imports/trevm` (downloaded by the first `laze build`).

## Deploy

Upload the `.cwasm` on the dealer's `/add-payload` page and assign it to a challenge with as many
IoT devices as should run it (VM Programs on the challenge page). The dealer sends it to the devices
with `PUT /vm` before `/connect`; `/connect` carries the addresses of all devices.

## Talk to it

From anything inside the tunnel, at a device's tunnel address:

    aiocoap-client coap://<device tunnel ip>/status
    aiocoap-client -m POST --payload 'hi' coap://<device tunnel ip>/inbox

From Rust (the challenge container already depends on `coap`):

    let url = format!("coap://{}/status", types::host_port(&device_ip.to_string(), types::COAP_PORT));
    let response = coap::UdpCoAPClient::get(&url).await?;
