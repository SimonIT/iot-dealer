use crate::DbPool;
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use rocket::State;
use rocket::http::Status;
use rocket_dyn_templates::{Template, context};
use types::models::{Container, IoTDevice};
use types::schema::{containers, iot_devices};

#[get("/container/<container_id>")]
pub(crate) async fn page(container_id: String, db: &State<DbPool>) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    let containers = containers::table
        .filter(containers::id.eq(&container_id))
        .load::<Container>(&mut conn);

    let container = containers;

    let devices = iot_devices::table
        .filter(iot_devices::reserved_id.eq(container_id))
        .load::<IoTDevice>(&mut conn);

    Ok(Template::render("container", context! {}))
}
