#[macro_use]
extern crate rocket;

mod coap_server;
mod utils;
mod web_server;

use crate::coap_server::coap_main;
use crate::web_server::rocket_main;
use diesel::SqliteConnection;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel_migrations::{EmbeddedMigrations, MigrationHarness, embed_migrations};
use dotenvy::dotenv;
use gzctf_server_api::apis::configuration::Configuration;
use std::env;
use std::sync::LazyLock;

pub type DbPool = Pool<ConnectionManager<SqliteConnection>>;

pub const MIGRATIONS: EmbeddedMigrations = embed_migrations!("migrations/");

static GZCTF_CONF: LazyLock<Configuration> = LazyLock::new(|| Configuration {
    base_path: "https://labctf.informatik.uni-bremen.de".to_string(),
    user_agent: None,
    client: Default::default(),
    basic_auth: None,
    oauth_access_token: None,
    bearer_access_token: None,
    api_key: None,
});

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

    tokio::join!(rocket_main(pool.clone()), coap_main(pool.clone()),);
}
