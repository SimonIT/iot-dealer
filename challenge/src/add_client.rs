use crate::{NETWORK_SIZE, State, WG_INTERFACE};
use ipnet::IpNet;
use rocket::serde::{Serialize, json::Json};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use wg_config_file::{ConfigurationFile, ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
use wg_netmanager::{Arch, Architecture};
use x25519_dalek::{PublicKey, StaticSecret};

#[post("/add_client", data = "<public_key>")]
fn add_client(state: State, public_key: String) -> Json<ConfigurationFile> {
    let challenge_conf = &state.conf.unwrap();

    challenge_conf.peers().push(
        PeerBuilder::default()
            .public_key_base64(&public_key)
            .allowed_ips(challenge_conf.peers().last().unwrap().allowed_ips().clone())
            .build()
            .unwrap(),
    );

    let mut server = Arch::get_wg_dev(WG_INTERFACE);
    let config = challenge_conf.format().as_str();
    server
        .sync_conf(config)
        .expect("Unable to sync configuration");
    debug!("Configuration synced: {:#?}", config);

    Json(
        ConfigurationFileBuilder::default()
            .interface(
                InterfaceBuilder::default()
                    .private_key(StaticSecret::random())
                    .listen_port(51820)
                    .build()
                    .unwrap(),
            )
            .peers(vec![
                PeerBuilder::default()
                    .public_key(state.public_key)
                    .endpoint(state.container_endpoint.unwrap())
                    .allowed_ips(challenge_conf.peers().last().unwrap().allowed_ips().clone())
                    .build()
                    .unwrap(),
            ])
            .build()
            .unwrap(),
    )
}
