mod add_device;

use crate::DbPool;
use crate::web_server::add_device::new;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use diesel::RunQueryDsl;
use diesel::dsl::insert_into;
use rocket::FromForm;
use rocket::State;
use rocket::form::Form;
use rocket_dyn_templates::{Template, context};
use std::net::IpAddr;
use types::models::IoTDevice;
use types::schema::iot_devices;

#[get("/")]
fn index(db: &State<DbPool>) -> Template {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let devices = iot_devices::table.load::<IoTDevice>(&mut conn).unwrap();
    Template::render(
        "index",
        context! {
            devices: devices
        },
    )
}

pub(crate) async fn rocket_main(pool: DbPool) {
    rocket::build()
        .mount("/", routes![index, new])
        .attach(Template::fairing())
        .manage(pool)
        .launch()
        .await
        .unwrap();
}
