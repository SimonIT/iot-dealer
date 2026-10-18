use crate::{NETWORK_SIZE, SharedState, State, WG_INTERFACE};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use ipnet::{IpNet, Ipv4AddrRange, Ipv4Net};
use rocket::State as RocketState;
use rocket::response::status::BadRequest;
use rocket::serde::json::Json;
use std::collections::HashSet;
use std::net::Ipv4Addr;
use wg_config_file::{ConfigurationFile, ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
use wg_netmanager::{Arch, Architecture};
use x25519_dalek::StaticSecret;

/// Pulls the next host address out of `pool`, skipping any address already claimed by the
/// server itself or the initial IoT device peers, since WireGuard requires each peer's
/// AllowedIPs to be unique - reusing one silently steals the route from whichever peer had it
/// before. `pool` only ever moves forward, so allocation is O(1) instead of rescanning every
/// existing peer on each call.
fn allocate_client_ip(pool: &mut Ipv4AddrRange, reserved: &HashSet<Ipv4Addr>) -> Ipv4Addr {
    pool.find(|ip| !reserved.contains(ip))
        .expect("No free IP addresses left in subnet")
}

/// Decodes the WireGuard public key sent by the browser, so malformed input is rejected
/// before an IP address is allocated for it.
fn parse_public_key(public_key: &str) -> Result<[u8; 32], BadRequest<&'static str>> {
    let bytes = BASE64_STANDARD
        .decode(public_key.trim())
        .map_err(|_| BadRequest("Public key is not valid base64"))?;
    <[u8; 32]>::try_from(bytes).map_err(|_| BadRequest("Public key must be 32 bytes"))
}

#[post("/add_client", data = "<public_key>")]
pub async fn add_client(
    state: &RocketState<SharedState>,
    public_key: String,
) -> Result<Json<ConfigurationFile>, BadRequest<&'static str>> {
    let public_key = parse_public_key(&public_key)?;
    let mut state = state.lock().await;
    let net = state.net.expect("Reservation not ready");
    let State {
        client_ip_pool,
        reserved_client_ips,
        ..
    } = &mut *state;
    let client_ip = allocate_client_ip(
        client_ip_pool.as_mut().expect("Reservation not ready"),
        reserved_client_ips,
    );

    let challenge_conf = state.conf.as_ref().expect("Reservation not ready");
    let mut peers = challenge_conf.peers().clone();

    peers.push(
        PeerBuilder::default()
            .public_key_bytes(&public_key)
            .allowed_ips(vec![IpNet::V4(Ipv4Net::new(client_ip, 32).unwrap())])
            .build()
            .unwrap(),
    );

    let server = Arch::get_wg_dev(WG_INTERFACE);
    let new_conf = ConfigurationFileBuilder::default()
        .interface(challenge_conf.interface().clone())
        .peers(peers)
        .build()
        .unwrap();
    let config = new_conf.format().unwrap();
    server
        .sync_conf(&config)
        .expect("Unable to sync configuration");
    debug!("Configuration synced: {:#?}", config);

    state.conf = Some(new_conf);

    Ok(Json(
        ConfigurationFileBuilder::default()
            .interface(
                InterfaceBuilder::default()
                    .private_key(StaticSecret::random())
                    .address(vec![IpNet::V4(Ipv4Net::new(client_ip, 32).unwrap())])
                    .build()
                    .unwrap(),
            )
            .peers(vec![
                PeerBuilder::default()
                    .public_key(state.public_key)
                    .endpoint(
                        state
                            .container_endpoint
                            .clone()
                            .expect("Reservation not ready"),
                    )
                    .allowed_ips(vec![IpNet::V4(net)])
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap(),
    ))
}
