use crate::DbPool;
use diesel::associations::HasTable;
use diesel_async::RunQueryDsl;
use rocket::State;
use rocket::http::Status;
use rocket_dyn_templates::Template;
use types::models::Challenge;
use types::schema::challenges::dsl::challenges;

#[get("/game/<game_id>")]
pub(crate) async fn page(game_id: i32, db: &State<DbPool>) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    let c = challenges::table.load::<Challenge>(&mut conn).unwrap();
}
