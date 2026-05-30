use rocket::{Error, Ignite, Rocket};

#[get("/")]
fn index() -> &'static str {
    "Hello, world!"
}

pub(crate) async fn rocket_main() -> Result<Rocket<Ignite>, Error> {
    rocket::build().mount("/", routes![index]).launch().await
}
