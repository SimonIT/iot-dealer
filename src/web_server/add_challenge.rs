use crate::utils::convert_error;
use crate::{DbPool, GZCTF_CONF};
use diesel::{RunQueryDsl, insert_into};
use gzctf_server_api::apis::edit_api::edit_get_game_challenges;
use rocket::State;
use rocket::form::Form;
use rocket::http::Status;
use rocket_dyn_templates::{Template, context};
use types::models::Challenge;
use types::schema::challenges::dsl::challenges;

#[get("/game/<game_id>/add-challenge")]
pub(crate) async fn page(game_id: i32, db: &State<DbPool>) -> Result<Template, Status> {
    match edit_get_game_challenges(&GZCTF_CONF, game_id).await {
        Ok(c) => Ok(Template::render(
            "add-challenge",
            context! {
                challenges: c
            },
        )),
        Err(e) => convert_error(e),
    }
}

#[post("/game/<game_id>/add-challenge", data = "<challenge>")]
pub(crate) fn submit(game_id: i32, db: &State<DbPool>, mut challenge: Form<Challenge>) {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    challenge.game_id = game_id;

    insert_into(challenges)
        .values(challenge.into_inner())
        .execute(&mut conn)
        .unwrap();
}
