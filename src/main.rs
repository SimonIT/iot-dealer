#![feature(future_join)]

#[macro_use]
extern crate rocket;

mod coap_server;
mod web_server;

use crate::coap_server::coap_main;
use crate::web_server::rocket_main;
use std::future::join;

#[tokio::main]
async fn main() {
    join!(rocket_main(), coap_main()).await;
}
