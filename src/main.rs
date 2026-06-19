#![feature(future_join)]

#[macro_use]
extern crate rocket;
#[macro_use]
extern crate rocket_sync_db_pools;

mod coap_server;
mod web_server;

use crate::coap_server::coap_main;
use crate::web_server::rocket_main;
use diesel::connection::SimpleConnection;
use diesel::r2d2::{ConnectionManager, Pool};
use diesel::{Connection, SqliteConnection};
use dotenvy::dotenv;
use std::env;
pub type DbPool = Pool<ConnectionManager<SqliteConnection>>;

#[tokio::main]
async fn main() {
    dotenv().ok();
    let database_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set");

    let manager = ConnectionManager::<SqliteConnection>::new(database_url);
    let pool = Pool::builder()
        .build(manager)
        .expect("Failed to create database connection pool");

    tokio::join!(rocket_main(pool.clone()), coap_main(pool.clone()),);
}
