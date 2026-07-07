#[macro_use]
extern crate rocket;

use coap::UdpCoAPClient;
use ipnet::{IpNet, Ipv4Net};
use rocket::tokio;
use rocket::tokio::time::sleep;
use rocket_dyn_templates::{Template, context};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use types::{ContainerUpRequest, ContainerUpResponse};
use wg_config_file::{ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
use wg_netmanager::{Arch, Architecture};
use x25519_dalek::{PublicKey, StaticSecret};

const WG_INTERFACE: &str = "wg0"; // Konfigurierbar?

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
const NETWORK_SIZE: usize = 24;

async fn reservation(secret: StaticSecret, wg: PublicKey) -> () {
    loop {
        let message = ContainerUpRequest {
            container_id: 0, // TODO detect
            wg: wg.to_bytes(),
            iot_device_number: IOT_DEVICE_NUMBER,
        };
        let mut data = vec![];

        ciborium::into_writer(&message, &mut data).unwrap();

        let _response = match UdpCoAPClient::post(URL, data).await {
            Ok(response) => response,
            Err(err) => {
                println!("coap error: {:?} retrying...", err);
                continue;
            }
        };

        let response: ContainerUpResponse =
            ciborium::from_reader(_response.message.payload.as_slice()).expect("REASON");

        if response.iot_devices.len() >= IOT_DEVICE_NUMBER {
            let mut server = Arch::get_wg_dev(WG_INTERFACE);
            server.create_device().expect("Unable to create device");
            match response.wg_ip {
                IpAddr::V4(ip) => {
                    let net = Ipv4Net::new(ip, NETWORK_SIZE as u8).unwrap();
                    server.set_ip(&ip, &net).unwrap();
                }
                IpAddr::V6(ip) => {
                    // What to do with ipv6?
                }
            }
            let conf = ConfigurationFileBuilder::default()
                .interface(
                    InterfaceBuilder::default()
                        .private_key(secret)
                        .listen_port(443)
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
                                    IpNet::new(vec_to_ip(d.wg_ip.clone()), NETWORK_SIZE as u8)
                                        .unwrap(),
                                ])
                                .endpoint(SocketAddr::new(vec_to_ip(d.ip.clone()), 51820))
                                .build()
                                .unwrap()
                        })
                        .collect(),
                )
                .build()
                .unwrap()
                .format();
            server.set_conf(&conf).unwrap_or_else(|_| {
                panic!("Something wrong with the configuration file:\n{}", conf)
            });
            server
                .check_device()
                .expect("Something wrong with the device");
            break;
        }
        sleep(Duration::from_secs(10)).await;
    }
}

#[launch]
async fn rocket() -> _ {
    let secret_key = StaticSecret::random();
    let public_key = PublicKey::from(&secret_key);
    tokio::task::spawn(reservation(secret_key, public_key));
    rocket::build()
        .mount("/", routes![index])
        .attach(Template::fairing())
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
