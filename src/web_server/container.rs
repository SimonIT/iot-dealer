use crate::DbPool;
use crate::utils::get_container_by_id;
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
        .load::<Container>(&mut conn)
        .unwrap();

    let con = containers.first();

    let devices = iot_devices::table
        .filter(iot_devices::reserved_id.eq(&container_id))
        .load::<IoTDevice>(&mut conn)
        .unwrap();

    match get_container_by_id(&container_id).await {
        Ok(c) => Ok(Template::render(
            "container",
            context! {
                gz_container: c,
                container: con,
                devices: devices,
            },
        )),
        Err(e) => Err(Status::NotFound),
    }
}
