use crate::DbPool;
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use rocket::State;
use rocket::http::Status;
use rocket_dyn_templates::{Template, context};
use types::models::{Challenge, Container};
use types::schema::{challenges, containers};

#[get("/challenge/<challenge_id>")]
pub(crate) async fn page(challenge_id: i32, db: &State<DbPool>) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    let c = challenges::table
        .filter(challenges::id.eq(challenge_id))
        .load::<Challenge>(&mut conn)
        .unwrap();

    let cc = c.first().unwrap();

    let containers = containers::table
        .filter(containers::challenge_id.eq(challenge_id))
        .load::<Container>(&mut conn)
        .unwrap();

    Ok(Template::render(
        "challenge",
        context! {
            challenge: cc,
            containers: containers,
        },
    ))
}
