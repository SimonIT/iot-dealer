mod add_challenge;
mod add_device;
mod challenge;
mod container;
mod game;
mod index;

use crate::DbPool;
use rocket_dyn_templates::Template;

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
        .attach(Template::fairing())
        .manage(pool)
        .launch()
        .await
        .unwrap();
}
