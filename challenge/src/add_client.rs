use crate::{
    CONTAINER_ID, DISTRIBUTION_HOST, RELAY_KEEPALIVE, SharedState, State, WG_INTERFACE,
    wg_device, dealer_post,
};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use coap::request::MessageClass;
use coap_lite::ResponseType;
use ipnet::{IpAddrRange, IpNet};
use rocket::State as RocketState;
use rocket::http::Status;
use rocket::response::status::BadRequest;
use rocket::response::status::Custom;
use rocket::serde::json::Json;
use std::collections::HashSet;
use std::net::IpAddr;
use types::{AddPlayerRequest, AddPlayerResponse, host_port};
use wg_config_file::{ConfigurationFile, ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
use x25519_dalek::StaticSecret;

/// Pulls the next host address out of `pool`, skipping any address already claimed by the
/// server itself or the initial IoT device peers, since WireGuard requires each peer's
/// AllowedIPs to be unique — reusing one silently steals the route from whichever peer had it
/// before. `pool` only ever moves forward, so allocation is O(1) instead of rescanning every
/// existing peer on each call.
fn allocate_client_ip(pool: &mut IpAddrRange, reserved: &HashSet<IpAddr>) -> IpAddr {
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

/// Asks the dealer to relay the WireGuard of the player with `public_key`.
async fn add_player(public_key: [u8; 32]) -> Result<AddPlayerResponse, Custom<&'static str>> {
    let unavailable = |message| Custom(Status::ServiceUnavailable, message);
    let request = AddPlayerRequest {
        container_id: CONTAINER_ID.clone(),
        wg: public_key,
    };
    let mut data = vec![];
    ciborium::into_writer(&request, &mut data).unwrap();

    let response = dealer_post("add_player", data).await.map_err(|e| {
            error!("Failed to reach the dealer: {e:?}");
            unavailable("Dealer unreachable")
        })?;
    if response.message.header.code != MessageClass::Response(ResponseType::Content) {
        error!(
            "Dealer refused to relay the player: {:?} {}",
            response.message.header.code,
            String::from_utf8_lossy(&response.message.payload)
        );
        return Err(unavailable("Dealer refused to relay the player"));
    }
    ciborium::from_reader(response.message.payload.as_slice()).map_err(|e| {
        error!("Invalid response from the dealer: {e}");
        unavailable("Invalid response from the dealer")
    })
}

#[post("/add_client", data = "<public_key>")]
pub async fn add_client(
    _player: crate::login::Player,
    state: &RocketState<SharedState>,
    public_key: String,
) -> Result<Json<ConfigurationFile>, Custom<&'static str>> {
    let public_key = parse_public_key(&public_key)
        .map_err(|BadRequest(message)| Custom(Status::BadRequest, message))?;
    // Asked before taking the lock, so other requests don't wait for the dealer.
    let relay = add_player(public_key).await?;
    // The container reaches the relay at the dealer's address it knows, the player maybe at
    // another one.
    let container_relay = host_port(&DISTRIBUTION_HOST, relay.relay_port);
    let player_relay = match &relay.public_host {
        Some(host) => host_port(host, relay.relay_port),
        None => container_relay.clone(),
    };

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
    // The client's address as /32 or /128, for the AllowedIPs and its interface address.
    let client_ips = vec![IpNet::from(client_ip)];

    let challenge_conf = state.conf.as_ref().expect("Reservation not ready");
    let mut peers = challenge_conf.peers().clone();
    peers.retain(|p| p.public_key().to_bytes() != public_key);
    peers.push(
        PeerBuilder::default()
            .public_key_bytes(&public_key)
            .allowed_ips(client_ips.clone())
            .endpoint(container_relay)
            .persistent_keepalive_seconds(RELAY_KEEPALIVE)
            .build()
            .unwrap(),
    );
    let new_conf = ConfigurationFileBuilder::default()
        .interface(challenge_conf.interface().clone())
        .peers(peers)
        .build()
        .unwrap();
    let config = new_conf.format().unwrap();
    wg_device::get_wg_dev(WG_INTERFACE)
        .sync_conf(&config)
        .expect("Unable to sync configuration");
    debug!("Configuration synced: {:#?}", config);
    state.conf = Some(new_conf);

    Ok(Json(
        ConfigurationFileBuilder::default()
            .interface(
                InterfaceBuilder::default()
                    .private_key(StaticSecret::random())
                    .address(client_ips)
                    .build()
                    .unwrap(),
            )
            .peers(vec![
                PeerBuilder::default()
                    .public_key(state.public_key)
                    .endpoint(player_relay)
                    .allowed_ips(vec![net.trunc()])
                    .persistent_keepalive_seconds(RELAY_KEEPALIVE)
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap(),
    ))
}
