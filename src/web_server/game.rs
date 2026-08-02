use crate::DbPool;
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use rocket::State;
use rocket::http::Status;
use rocket_dyn_templates::{Template, context};
use types::models::Challenge;
use types::schema::challenges;

#[get("/game/<game_id>")]
pub(crate) async fn page(game_id: i32, db: &State<DbPool>) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    let challenges = challenges::table
        .filter(challenges::game_id.eq(game_id))
        .load::<Challenge>(&mut conn)
        .unwrap();

    Ok(Template::render(
        "game",
        context! {
            challenges: challenges
        },
    ))
}
