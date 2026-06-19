#[macro_use]
extern crate rocket;

use std::net::IpAddr;
use coap::UdpCoAPClient;
use ipnet::Ipv4Net;
use rocket::tokio;
use types::{ContainerUpRequest, ContainerUpResponse};
use wg_netmanager::{Arch, Architecture};
use x25519_dalek::{PublicKey, StaticSecret};

#[get("/")]
fn index() -> &'static str {
    "Hello, world!"
}

const URL: &str = "coap://127.0.0.1:5683/challenge_up"; // TODO config

const IOT_DEVICE_NUMBER: usize = 2;

async fn reservation(wg: PublicKey) -> () {
    loop {
        let message = ContainerUpRequest {
            container_id: 0, // TODO detect
            wg: wg.to_bytes(),
            iot_device_number: IOT_DEVICE_NUMBER, // TODO config
        };
        let mut data = vec![];

        ciborium::into_writer(&message, &mut data).unwrap();

        let _response = UdpCoAPClient::post(URL, data).await.unwrap();

        let response: ContainerUpResponse =
            ciborium::from_reader(_response.message.payload.as_slice()).expect("REASON");

        if response.iot_devices.len() >= IOT_DEVICE_NUMBER {
            // TODO configure wg
            let mut server = Arch::get_wg_dev("wg0"); // Konfigurierbar?
            server.create_device();
            match response.wg_ip {
                IpAddr::V4(ip) => {
                    let net = Ipv4Net::new(ip, 24).unwrap(); // Kofigurierbar? Wie groß
                    server.set_ip(&ip, &net).unwrap();

                }
                IpAddr::V6(ip) => {
                    // What to do with ipv6?
                }
            }
            let conf = ""; // TODO config
            server.set_conf(conf);
            server.check_device().expect("TODO: panic message");
            break;
        }
    }
}

#[launch]
fn rocket() -> _ {
    let secret_key = StaticSecret::random();
    let public_key = PublicKey::from(&secret_key);
    tokio::task::spawn(reservation(public_key));
    rocket::build().mount("/", routes![index])
}

// TODO start wg

// TODO send request to coap server with id/ wg public key and

// TODO web interface
