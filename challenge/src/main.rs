#![allow(clippy::result_large_err)]

mod add_client;
mod login;
mod wg_device;
mod wg_router;

#[macro_use]
extern crate rocket;

use coap::UdpCoAPClient;
use coap::client::CoAPClient;
use coap::dtls::UdpDtlsConfig;
use coap::request::{MessageClass, RequestBuilder};
use coap_lite::{RequestType, ResponseType};
use gethostname::gethostname;
use ipnet::{IpAddrRange, IpNet};
use rocket::config::Config;
use rocket::http::ContentType;
use rocket::tokio;
use rocket::tokio::sync::Mutex;
use rocket::tokio::time::sleep;
use rocket_dyn_templates::{Template, context};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use std::collections::{HashMap, HashSet};
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use types::{COAP_PORT, ContainerUpRequest, ContainerUpResponse, host_port};
use webrtc_dtls::cipher_suite::CipherSuiteId;
use wg_config_file::{ConfigurationFile, ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
use x25519_dalek::{PublicKey, StaticSecret};

struct State {
    public_key: PublicKey,
    /// Configuration of the WireGuard interface, the source of truth for `sync_conf`.
    conf: Option<ConfigurationFile>,
    /// Network of the tunnel, IPv4 or IPv6 as the dealer assigns it.
    net: Option<IpNet>,
    /// Remaining host addresses in `net` not yet handed to a peer.
    client_ip_pool: Option<IpAddrRange>,
    /// Host addresses in `net` already claimed by the server itself or the initial IoT device peers.
    reserved_client_ips: HashSet<IpAddr>,
    /// GZ::CTF team the container was started for and where its players log in, see
    /// [`Gzctf`].
    gzctf: Option<Gzctf>,
}

/// Where the players log in, known once the dealer answered the reservation.
#[derive(Clone)]
struct Gzctf {
    /// Base URL of GZ::CTF, the dealer's unless overridden by `GZCTF_URL`.
    url: String,
    /// Only members of this team, and GZ::CTF admins, may use the container.
    team_id: i32,
}

type SharedState = Arc<Mutex<State>>;

const WG_INTERFACE: &str = "wg0";

/// Default UDP port of the WireGuard interface. The IoT devices and players reach it through the
/// dealer's relays, so GZ::CTF doesn't have to map it. Until a relay knows the container, it sends
/// to the container's GZ::CTF port, so the web server's port number is kept.
const DEFAULT_WG_PORT: u16 = 51820;

/// UDP port of the WireGuard interface, [`DEFAULT_WG_PORT`] unless overridden by `WG_PORT`.
static WG_PORT: LazyLock<u16> = LazyLock::new(|| {
    env::var("WG_PORT").map_or(DEFAULT_WG_PORT, |p| {
        p.parse().expect("WG_PORT must be a port number")
    })
});

static DISTRIBUTION_HOST: LazyLock<String> =
    LazyLock::new(|| env::var("DISTRIBUTION_HOST").expect("DISTRIBUTION_HOST must be set"));

/// Hex-encoded master secret for DTLS PSK derivation, shared with the dealer.
static COAP_MASTER_SECRET: LazyLock<Option<Vec<u8>>> = LazyLock::new(|| {
    env::var("COAP_MASTER_SECRET").ok().and_then(|hex| {
        if hex.is_empty() {
            return None;
        }
        let bytes = hex::decode(&hex).expect("COAP_MASTER_SECRET must be valid hex");
        Some(bytes)
    })
});

/// Seconds between the keepalives sent to the IoT devices and players through the dealer's
/// relays. They tell a relay where the container is and keep a NAT in front of it open.
const RELAY_KEEPALIVE: u16 = 25;

fn template_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("templates")
}

/// The styles shared with the distribution server, see [`types::COMMON_CSS`].
#[get("/common.css")]
pub(crate) fn common_css() -> (ContentType, &'static str) {
    (ContentType::CSS, types::COMMON_CSS)
}

#[get("/")]
async fn index(player: login::Player, state: &rocket::State<SharedState>) -> Template {
    let state = state.lock().await;
    let peers: HashMap<String, IpAddr> = state
        .conf
        .as_ref()
        .map(|conf| {
            conf.peers()
                .iter()
                .map(|peer| {
                    let key = BASE64_STANDARD.encode(peer.public_key().to_bytes());
                    let ip = peer
                        .allowed_ips()
                        .first()
                        .map(|net| net.addr())
                        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                    (key, ip)
                })
                .collect()
        })
        .unwrap_or_default();
    Template::render(
        "index",
        context! {
            conf: peers,
            user_name: player.user_name,
        },
    )
}

/// URL of a CoAP resource of the dealer.
fn dealer_url(path: &str) -> String {
    format!("coap://{}/{path}", host_port(&DISTRIBUTION_HOST, COAP_PORT))
}

static CONTAINER_ID: LazyLock<String> = LazyLock::new(|| gethostname().into_string().unwrap());

/// Sends a CoAP POST to the dealer, using DTLS when `COAP_MASTER_SECRET` is set.
pub(crate) async fn dealer_post(
    path: &str,
    payload: Vec<u8>,
) -> std::io::Result<coap_lite::CoapResponse> {
    if let Some(master_secret) = COAP_MASTER_SECRET.as_ref() {
        let psk = types::derive_psk(master_secret, &CONTAINER_ID);
        let container_id = CONTAINER_ID.clone();
        let config = webrtc_dtls::config::Config {
            psk: Some(Arc::new(move |_server_hint| Ok(psk.to_vec()))),
            psk_identity_hint: Some(container_id.into_bytes()),
            cipher_suites: vec![CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8],
            ..Default::default()
        };
        let dest: std::net::SocketAddr = host_port(&DISTRIBUTION_HOST, COAP_PORT)
            .parse()
            .expect("invalid DISTRIBUTION_HOST");
        let dtls_config = UdpDtlsConfig {
            config,
            dest_addr: dest,
        };
        let client = CoAPClient::from_udp_dtls_config(dtls_config).await?;
        let domain = host_port(&DISTRIBUTION_HOST, COAP_PORT);
        let request = RequestBuilder::new(path, RequestType::Post)
            .domain(domain)
            .data(Some(payload))
            .build();
        client.send(request).await
    } else {
        UdpCoAPClient::post(&dealer_url(path), payload).await
    }
}

async fn reservation(secret: StaticSecret, state: SharedState) {
    loop {
        let public_key = {
            let state = state.lock().await;
            state.public_key
        };

        let message = ContainerUpRequest {
            container_id: CONTAINER_ID.clone(),
            wg: public_key.to_bytes(),
        };
        let mut data = vec![];

        ciborium::into_writer(&message, &mut data).unwrap();

        let _response = match dealer_post("challenge_up", data).await {
            Ok(response) => response,
            Err(err) => {
                error!("coap error: {:?} retrying...", err);
                sleep(Duration::from_secs(10)).await;
                continue;
            }
        };

        if _response.message.header.code != MessageClass::Response(ResponseType::Content) {
            error!(
                "No successful response: {:?}",
                _response.message.header.code
            );
            sleep(Duration::from_secs(10)).await;
            continue;
        }

        let response: ContainerUpResponse =
            ciborium::from_reader(_response.message.payload.as_slice()).expect("REASON");

        let ip = response.wg_ip;
        let net = IpNet::new(ip, response.wg_prefix_len).expect("Invalid WireGuard network");
        let mut server = wg_device::get_wg_dev(WG_INTERFACE);
        if !server.check_device().unwrap() {
            server.create_device().expect("Unable to create device");
        }
        wg_device::set_ip(&mut *server, WG_INTERFACE, net).unwrap();
        let conf = ConfigurationFileBuilder::default()
            .interface(
                InterfaceBuilder::default()
                    .private_key(secret.clone())
                    .listen_port(*WG_PORT)
                    .build()
                    .unwrap(),
            )
            .peers(
                response
                    .iot_devices
                    .iter()
                    .map(|d| {
                        let mut peer = PeerBuilder::default();
                        peer.public_key_bytes(d.wg.as_slice())
                            .allowed_ips(vec![IpNet::from(vec_to_ip(d.wg_ip.clone().unwrap()))]);
                        // The dealer relays to the device.
                        peer.endpoint(host_port(&DISTRIBUTION_HOST, response.relay_port))
                            .persistent_keepalive_seconds(RELAY_KEEPALIVE);
                        peer.build().unwrap()
                    })
                    .collect(),
            )
            .build()
            .unwrap();
        let mut reserved_client_ips: HashSet<IpAddr> = conf
            .peers()
            .iter()
            .flat_map(|p| p.allowed_ips().iter())
            .map(|ip_net| ip_net.addr())
            .collect();
        reserved_client_ips.insert(ip);
        // IPv6 `hosts()` start with the network address, the subnet-router anycast address.
        reserved_client_ips.insert(net.network());

        let conf_file = conf.format().unwrap();
        server.set_conf(&conf_file).unwrap_or_else(|e| {
            panic!(
                "Something went wrong: {:?}\n\nThe configuration file:\n{}",
                e, conf_file
            )
        });
        if !server.check_device().unwrap() {
            panic!("Something wrong with the device");
        }

        // `WireguardDevice` is not Send. Ensure it is dropped before the
        // async mutex is awaited below.
        drop(server);

        {
            let mut state = state.lock().await;
            state.conf = Some(conf);
            state.net = Some(net);
            state.client_ip_pool = Some(net.hosts());
            state.reserved_client_ips = reserved_client_ips;
            state.gzctf = Some(Gzctf {
                url: env::var("GZCTF_URL").unwrap_or(response.gzctf_url),
                team_id: response.team_id,
            });
        }

        break;
    }
}

#[launch]
async fn rocket() -> _ {
    let secret_key = StaticSecret::random();
    let public_key = PublicKey::from(&secret_key);
    let state = Arc::new(Mutex::new(State {
        public_key,
        conf: None,
        net: None,
        client_ip_pool: None,
        reserved_client_ips: HashSet::new(),
        gzctf: None,
    }));

    // Force PSK derivation before removing the secret from the environment.
    let _ = &*COAP_MASTER_SECRET;
    // SAFETY: single-threaded at this point (before Rocket's async runtime spawns workers).
    unsafe { env::remove_var("COAP_MASTER_SECRET") };

    // Pick the backend before the first request needs it, so it is logged at startup.
    let _ = *wg_device::BACKEND;
    tokio::task::spawn(reservation(secret_key, Arc::clone(&state)));

    let figment = Config::figment()
        .merge(("template_dir", template_root()))
        // Without a configured `secret_key`, the logins are lost on a restart.
        .join(("secret_key", random_secret_key()));
    rocket::custom(figment)
        .mount(
            "/",
            routes![
                common_css,
                index,
                add_client::add_client,
                login::page,
                login::submit,
                login::logout
            ],
        )
        .register("/", catchers![login::unauthorized])
        .attach(Template::fairing())
        .manage(state)
}

/// A secret key for the private cookies, used if none is configured.
fn random_secret_key() -> Vec<u8> {
    let mut key = vec![0; 64];
    getrandom::fill(&mut key).expect("No randomness for the secret key");
    key
}

fn vec_to_ip(vec: Vec<u8>) -> IpAddr {
    match vec.len() {
        4 => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(vec.as_slice()).expect("invalid IPv4 address"),
        )),
        16 => IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(vec.as_slice()).expect("invalid IPv6 address"),
        )),
        _ => {
            panic!("invalid ip");
        }
    }
}
