mod add_challenge;
mod add_device;
mod challenge;
mod game;
mod index;

use crate::DbPool;
use base64::Engine;
use diesel::RunQueryDsl;
use rocket_dyn_templates::Template;

pub(crate) async fn rocket_main(pool: DbPool) {
    rocket::build()
        .mount("/", routes![index::page, add_device::page])
        .attach(Template::fairing())
        .manage(pool)
        .launch()
        .await
        .unwrap();
}
