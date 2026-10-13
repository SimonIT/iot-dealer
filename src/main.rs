#[macro_use]
extern crate rocket;

mod coap_server;
mod utils;
mod web_server;

use crate::coap_server::{COAP_PORT, coap_main};
use crate::web_server::rocket_main;
use coap::UdpCoAPClient;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::{ExpressionMethods, RunQueryDsl, SqliteConnection};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};
use dotenvy::dotenv;
use gzctf_server_api::apis::account_api::{account_log_in, account_log_out};
use gzctf_server_api::apis::admin_api::admin_instances;
use gzctf_server_api::apis::configuration::Configuration;
use gzctf_server_api::models::LoginModel;
use std::collections::VecDeque;
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{LazyLock, Mutex};
use types::models::IoTDevice;
use types::schema::iot_devices::dsl::iot_devices as iot_devices_dsl;
use types::schema::iot_devices::reserved_id;

pub type DbPool = Pool<ConnectionManager<SqliteConnection>>;

pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/");

static GZCTF_CONF: LazyLock<Configuration> = LazyLock::new(|| Configuration {
    base_path: format!(
        "https://{}",
        env::var("GZCTF_HOST").expect("GZCTF_HOST must be set")
    ),
    user_agent: None,
    client: reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap(),
    basic_auth: None,
    oauth_access_token: None,
    bearer_access_token: None,
    api_key: None,
});

static INSTANCE_QUEUE: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

async fn instance_alive_check(pool: DbPool) {
    tokio::task::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_mins(1)).await;

            let queued: Vec<String> = match INSTANCE_QUEUE.lock() {
                Ok(queue) => queue.iter().cloned().collect(),
                Err(e) => {
                    error!("Failed to lock INSTANCE_QUEUE: {}", e);
                    continue;
                }
            };

            if queued.is_empty() {
                debug!("No instances queued");
                continue;
            }

            let instances = match admin_instances(&GZCTF_CONF).await {
                Ok(instances) => instances,
                Err(e) => {
                    error!("Failed to fetch instances: {}", e);
                    continue;
                }
            };

            let running: Vec<&String> = instances
                .data
                .iter()
                .filter_map(|x| x.container_id.as_ref())
                .collect();

            let stopped_containers: Vec<String> = queued
                .into_iter()
                .filter(|instance| !running.contains(&instance))
                .collect();

            if stopped_containers.is_empty() {
                continue;
            }

            info!("Container {:?} stopped", stopped_containers);

            let mut connection = pool
                .get()
                .expect("Failed to get database connection from pool");

            let devices = diesel::update(iot_devices_dsl)
                .filter(reserved_id.eq_any(&stopped_containers))
                .set(reserved_id.eq(&None::<String>))
                .get_results::<IoTDevice>(&mut connection)
                .expect("Failed to release IoT devices");

            for d in devices {
                let ip = match d.ip.len() {
                    4 => IpAddr::V4(Ipv4Addr::from_octets(d.ip.as_slice().try_into().unwrap())),
                    16 => IpAddr::V6(Ipv6Addr::from_octets(d.ip.as_slice().try_into().unwrap())),
                    _ => {
                        error!("Invalid IP length for device {}: {:?}", d.id, d.ip);
                        continue;
                    }
                };
                let url = format!("coap://{}:{}/disconnect", ip, COAP_PORT);
                if let Err(e) = UdpCoAPClient::delete(&url).await {
                    error!("Failed to disconnect device {}: {}", d.id, e);
                }
            }

            if let Ok(mut queue) = INSTANCE_QUEUE.lock() {
                queue.retain(|x| !stopped_containers.contains(x));
            }
        }
    });
}

#[rocket::main]
async fn main() {
    dotenv().ok();
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");

    let manager = ConnectionManager::<SqliteConnection>::new(database_url);
    let pool = Pool::builder()
        .build(manager)
        .expect("Failed to create database connection pool");

    let mut conn = pool
        .get()
        .expect("Failed to get database connection from pool");

    conn.run_pending_migrations(MIGRATIONS)
        .expect("Error running migrations");

    account_log_in(
        &GZCTF_CONF,
        LoginModel::new(
            env::var("GZCTF_USER").expect("GZCTF_USER must be set"),
            env::var("GZCTF_PW").expect("GZCTF_PW must be set"),
        ),
    )
    .await
    .expect("Login to GZ::CTF failed");

    tokio::join!(
        rocket_main(pool.clone()),
        coap_main(pool.clone()),
        instance_alive_check(pool.clone()),
    );

    account_log_out(&GZCTF_CONF)
        .await
        .expect("Logout from GZ::CTF failed");
}
