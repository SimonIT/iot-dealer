use crate::utils::{convert_error, find_container};
use crate::{DbPool, GZCTF_CONF};
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use gzctf_server_api::apis::admin_api::admin_instances;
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

    let cc = match c.first() {
        Some(cc) => cc,
        None => return Err(Status::NotFound),
    };

    let containers = containers::table
        .filter(containers::challenge_id.eq(challenge_id))
        .load::<Container>(&mut conn)
        .unwrap();

    let instances = match admin_instances(&GZCTF_CONF).await {
        Ok(instances) => instances.data,
        Err(e) => return convert_error(e),
    };

    // GZ::CTF only lists running instances, so a container without one has been stopped.
    let containers = containers
        .iter()
        .map(|container| (container, find_container(&instances, &container.id)))
        .collect::<Vec<_>>();

    Ok(Template::render(
        "challenge",
        context! {
            challenge: cc,
            containers: containers,
        },
    ))
}
