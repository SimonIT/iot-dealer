use crate::DbPool;
use diesel::RunQueryDsl;
use diesel::prelude::*;
use rocket::State;
use rocket_dyn_templates::{Template, context};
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
        .mount("/", routes![index])
        .attach(Template::fairing())
        .manage(pool)
        .launch()
        .await
        .unwrap();
}
