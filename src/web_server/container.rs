use crate::DbPool;
use crate::reachability::with_reachability;
use crate::utils::get_container_by_id;
use crate::web_server::login::Admin;
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use rocket::State;
use rocket::http::Status;
use rocket_dyn_templates::{Template, context};
use types::models::{Container, IoTDevice};
use types::schema::{containers, iot_devices};

#[get("/container/<container_id>")]
pub(crate) async fn page(
    _admin: Admin,
    container_id: &str,
    db: &State<DbPool>,
) -> Result<Template, Status> {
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

    // Stopped containers are gone from GZ::CTF but still known from the database.
    let gz_container = get_container_by_id(container_id).await.ok();
    if gz_container.is_none() && con.is_none() {
        return Err(Status::NotFound);
    }

    Ok(Template::render(
        "container",
        context! {
            gz_container: gz_container,
            container: con,
            devices: with_reachability(devices),
        },
    ))
}
