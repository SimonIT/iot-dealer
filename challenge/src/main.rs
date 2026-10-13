mod add_client;

#[macro_use]
extern crate rocket;

use coap::UdpCoAPClient;
use coap::request::MessageClass;
use coap_lite::ResponseType;
use gethostname::gethostname;
use ipnet::{IpNet, Ipv4AddrRange, Ipv4Net};
use rocket::config::Config;
use rocket::tokio;
use rocket::tokio::sync::Mutex;
use rocket::tokio::time::sleep;
use rocket_dyn_templates::{Template, context};
use std::collections::HashSet;
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use types::{ContainerUpRequest, ContainerUpResponse};
use wg_config_file::{ConfigurationFile, ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
use wg_netmanager::{Arch, Architecture};
use x25519_dalek::{PublicKey, StaticSecret};

struct State {
    public_key: PublicKey,
    container_endpoint: Option<String>,
    conf: Option<ConfigurationFile>,
    net: Option<Ipv4Net>,
    /// Remaining host addresses in `net` not yet handed to a peer.
    client_ip_pool: Option<Ipv4AddrRange>,
    /// Host addresses in `net` already claimed by the server itself or the initial IoT device peers.
    reserved_client_ips: HashSet<Ipv4Addr>,
}

type SharedState = Arc<Mutex<State>>;

const WG_INTERFACE: &str = "wg0";

const DISTRIBUTION_HOST: LazyLock<String> =
    LazyLock::new(|| env::var("DISTRIBUTION_HOST").expect("DISTRIBUTION_HOST must be set"));

const COAP_PORT: u16 = 5683;

fn template_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("templates")
}

#[get("/")]
fn index() -> Template {
    let server = Arch::get_wg_dev(WG_INTERFACE);
    let conf = server.retrieve_conf().unwrap_or_default();
    Template::render(
        "index",
        context! {
            conf: conf,
        },
    )
}

const NETWORK_SIZE: u8 = 24;

static CONTAINER_ID: LazyLock<String> = LazyLock::new(|| gethostname().into_string().unwrap());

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

        let url = &format!(
            "coap://{}:{}/challenge_up",
            DISTRIBUTION_HOST.as_str(),
            COAP_PORT
        );

        let _response = match UdpCoAPClient::post(url, data).await {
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

        let mut server = Arch::get_wg_dev(WG_INTERFACE);
        let check = server.check_device().unwrap();
        if !check {
            server.create_device().expect("Unable to create device");
        }
        let (ip, net) = match response.wg_ip {
            IpAddr::V4(ip) => (ip, Ipv4Net::new(ip, NETWORK_SIZE).unwrap()),
            IpAddr::V6(_ip) => {
                error!("IPv6 not supported");
                // What to do with ipv6?
                todo!();
            }
        };
        server.set_ip(&ip, &net).unwrap();
        let conf = ConfigurationFileBuilder::default()
            .interface(
                InterfaceBuilder::default()
                    .private_key(secret)
                    .address(vec![IpNet::V4(net)])
                    .listen_port(80)
                    .build()
                    .unwrap(),
            )
            .peers(
                response
                    .iot_devices
                    .iter()
                    .map(|d| {
                        PeerBuilder::default()
                            .public_key_bytes(d.wg.as_slice())
                            .allowed_ips(vec![
                                IpNet::new(vec_to_ip(d.wg_ip.clone().unwrap()), NETWORK_SIZE)
                                    .unwrap(),
                            ])
                            .endpoint_socket_addr(SocketAddr::new(vec_to_ip(d.ip.clone()), 51820))
                            .build()
                            .unwrap()
                    })
                    .collect(),
            )
            .build()
            .unwrap();
        let mut reserved_client_ips: HashSet<Ipv4Addr> = conf
            .peers()
            .iter()
            .flat_map(|p| p.allowed_ips().iter())
            .filter_map(|ip_net| match ip_net {
                IpNet::V4(v4) => Some(v4.addr()),
                IpNet::V6(_) => None,
            })
            .collect();
        reserved_client_ips.insert(ip);

        let conf_file = conf.format();
        server.set_conf(&conf_file).unwrap_or_else(|_| {
            panic!(
                "Something wrong with the configuration file:\n{}",
                conf_file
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
            state.container_endpoint = Some(response.endpoint);
            state.conf = Some(conf);
            state.net = Some(net);
            state.client_ip_pool = Some(net.hosts());
            state.reserved_client_ips = reserved_client_ips;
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
        container_endpoint: None,
        conf: None,
        net: None,
        client_ip_pool: None,
        reserved_client_ips: HashSet::new(),
    }));

    tokio::task::spawn(reservation(secret_key, Arc::clone(&state)));

    rocket::custom(Config::figment().merge(("template_dir", template_root())))
        .mount("/", routes![index, add_client::add_client])
        .attach(Template::fairing())
        .manage(state)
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
