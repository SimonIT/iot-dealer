#[macro_use]
extern crate rocket;

use coap::UdpCoAPClient;
use ipnet::Ipv4Net;
use rocket::tokio;
use rocket::tokio::time::sleep;
use rocket_dyn_templates::{Template, context};
use std::net::IpAddr;
use std::time::Duration;
use types::{ContainerUpRequest, ContainerUpResponse};
use wg_netmanager::{Arch, Architecture};
use x25519_dalek::{PublicKey, StaticSecret};

#[get("/")]
fn index() -> Template {
    let server = Arch::get_wg_dev("wg0"); // Konfigurierbar?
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

async fn reservation(wg: PublicKey) -> () {
    loop {
        let message = ContainerUpRequest {
            container_id: 0, // TODO detect
            wg: wg.to_bytes(),
            iot_device_number: IOT_DEVICE_NUMBER, // TODO config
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
            // TODO configure wg
            let mut server = Arch::get_wg_dev("wg0"); // Konfigurierbar?
            server.create_device().expect("TODO: panic message");
            match response.wg_ip {
                IpAddr::V4(ip) => {
                    let net = Ipv4Net::new(ip, 24).unwrap(); // Konfigurierbar? Wie groß
                    server.set_ip(&ip, &net).unwrap();
                }
                IpAddr::V6(ip) => {
                    // What to do with ipv6?
                }
            }
            let conf = ""; // TODO config
            server.set_conf(conf).expect("Why?");
            server.check_device().expect("TODO: panic message");
            break;
        }
        sleep(Duration::from_secs(10)).await;
    }
}

#[launch]
async fn rocket() -> _ {
    let secret_key = StaticSecret::random();
    let public_key = PublicKey::from(&secret_key);
    tokio::task::spawn(reservation(public_key));
    rocket::build()
        .mount("/", routes![index])
        .attach(Template::fairing())
}

// TODO start wg

// TODO send request to coap server with id/ wg public key and

// TODO web interface
