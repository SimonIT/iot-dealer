mod add_challenge;
mod add_device;
mod challenge;
mod container;
mod game;
mod index;
pub(crate) mod login;
mod payloads;

use crate::DbPool;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use rocket::http::ContentType;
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

/// The styles shared with the challenge containers, see [`types::COMMON_CSS`].
#[get("/common.css")]
pub(crate) fn common_css() -> (ContentType, &'static str) {
    (ContentType::CSS, types::COMMON_CSS)
}

/// A secret key for the private cookies, used if none is configured.
fn random_secret_key() -> Vec<u8> {
    let mut key = vec![0; 64];
    getrandom::fill(&mut key).expect("No randomness for the secret key");
    key
}

pub(crate) async fn rocket_main(pool: DbPool) {
    // VM programs are larger than Rocket's default limits. Rocket.toml and `ROCKET_LIMITS` still
    // override these.
    let figment = rocket::Config::figment()
        .join(("limits.file", payloads::MAX_PROGRAM_SIZE))
        .join(("limits.data-form", payloads::MAX_PROGRAM_SIZE))
        // Without a configured `secret_key`, the logins are lost on a restart.
        .join(("secret_key", random_secret_key()));
    rocket::custom(figment)
        .mount(
            "/",
            routes![
                common_css,
                index::page,
                login::page,
                login::submit,
                login::logout,
                game::page,
                challenge::page,
                challenge::settings,
                challenge::delete,
                container::page,
                add_challenge::page,
                add_challenge::submit,
                add_device::page,
                add_device::submit,
                add_device::delete,
                payloads::page,
                payloads::upload_page,
                payloads::upload,
                payloads::delete,
                payloads::assign,
                payloads::unassign
            ],
        )
        .register("/", catchers![login::unauthorized])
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
