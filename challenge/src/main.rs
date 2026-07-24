mod add_client;

#[macro_use]
extern crate rocket;

use coap::UdpCoAPClient;
use gethostname::gethostname;
use ipnet::{IpNet, Ipv4Net};
use rocket::config::Config;
use rocket::tokio;
use rocket::tokio::time::sleep;
use rocket_dyn_templates::{Template, context};
use std::cell::LazyCell;
use std::collections::HashMap;
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use types::{ContainerUpRequest, ContainerUpResponse};
use wg_config_file::{ConfigurationFile, ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
use wg_netmanager::error::BoxResult;
use wg_netmanager::{Arch, Architecture};
use x25519_dalek::{PublicKey, StaticSecret};

struct State {
    public_key: PublicKey,
    container_endpoint: Option<String>,
    conf: Option<ConfigurationFile>,
}

const WG_INTERFACE: &str = "wg0"; // Konfigurierbar?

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

const URL: &str = "coap://127.0.0.1:5683/challenge_up"; // TODO config

const IOT_DEVICE_NUMBER: usize = 2;
const NETWORK_SIZE: u8 = 24;

static CONTAINER_ID: LazyCell<String> = LazyCell::new(|| gethostname().into_string().unwrap());

async fn reservation(secret: StaticSecret, mut state: &mut State) -> () {
    loop {
        let message = ContainerUpRequest {
            container_id: *CONTAINER_ID,
            wg: state.public_key.to_bytes(),
        };
        let mut data = vec![];

        ciborium::into_writer(&message, &mut data).unwrap();

        let _response = match UdpCoAPClient::post(URL, data).await {
            Ok(response) => response,
            Err(err) => {
                println!("coap error: {:?} retrying...", err);
                sleep(Duration::from_secs(10)).await;
                continue;
            }
        };

        let response: ContainerUpResponse =
            ciborium::from_reader(_response.message.payload.as_slice()).expect("REASON");

        state.container_endpoint = Some(response.endpoint);

        if response.iot_devices.len() >= IOT_DEVICE_NUMBER {
            let mut server = Arch::get_wg_dev(WG_INTERFACE);
            let check = server.check_device().unwrap();
            if !check {
                server.create_device().expect("Unable to create device");
            }
            let (ip, net) = match response.wg_ip {
                IpAddr::V4(ip) => (ip, Ipv4Net::new(ip, NETWORK_SIZE).unwrap()),
                IpAddr::V6(ip) => {
                    error!("IPv6 not supported");
                    // What to do with ipv6?
                    todo!();
                }
            };
            server.set_ip(&ip, &net).unwrap();
            let conf = &ConfigurationFileBuilder::default()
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
                                    IpNet::new(vec_to_ip(d.wg_ip.clone()), NETWORK_SIZE).unwrap(),
                                ])
                                .endpoint_socket_addr(SocketAddr::new(
                                    vec_to_ip(d.ip.clone()),
                                    51820,
                                ))
                                .build()
                                .unwrap()
                        })
                        .collect(),
                )
                .build()
                .unwrap();
            state.conf = Some(conf.clone());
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
            break;
        }
    }
}

#[launch]
async fn rocket() -> _ {
    let my_public_ip = Ipv4Addr::from_octets([10, 0, 0, 1]);
    let secret_key = StaticSecret::random();
    let public_key = PublicKey::from(&secret_key);
    let mut state = State {
        public_key,
        container_endpoint: None,
        conf: None,
    };
    tokio::task::spawn(reservation(secret_key, &mut state));
    rocket::custom(Config::figment().merge(("template_dir", template_root())))
        .mount("/", routes![index])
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
