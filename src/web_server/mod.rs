use crate::DbPool;
use rocket_dyn_templates::{Template, context};

#[get("/")]
fn index() -> Template {
    Template::render("index", context! {})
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
