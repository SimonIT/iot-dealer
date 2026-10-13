mod add_challenge;
mod add_device;
mod challenge;
mod container;
mod game;
mod index;

use crate::DbPool;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rocket_dyn_templates::Template;
use rocket_dyn_templates::tera::{self, Value, try_get_value};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub fn base64_encode_filter(value: &Value, _args: &HashMap<String, Value>) -> tera::Result<Value> {
    let input = try_get_value!("base64_encode", "value", Vec<u8>, value);
    Ok(Value::String(BASE64.encode(input)))
}

pub fn ip_encode_filter(value: &Value, _args: &HashMap<String, Value>) -> tera::Result<Value> {
    let input = try_get_value!("ip_encode", "value", Vec<u8>, value);
    match input.len() {
        4 => Ok(Value::String(
            Ipv4Addr::from_octets(<[u8; 4]>::try_from(input).unwrap()).to_string(),
        )),
        16 => Ok(Value::String(
            Ipv6Addr::from_octets(<[u8; 16]>::try_from(input).unwrap()).to_string(),
        )),
        _ => Err(tera::Error::msg("Invalid IP address")),
    }
}

pub(crate) async fn rocket_main(pool: DbPool) {
    rocket::build()
        .mount(
            "/",
            routes![
                index::page,
                game::page,
                challenge::page,
                container::page,
                add_challenge::page,
                add_challenge::submit,
                add_device::page,
                add_device::submit
            ],
        )
        .attach(Template::custom(|engines| {
            engines
                .tera
                .register_filter("base64_encode", base64_encode_filter);

            engines.tera.register_filter("ip_encode", ip_encode_filter)
        }))
        .manage(pool)
        .launch()
        .await
        .unwrap();
}
