use crate::DbPool;
use diesel_async::RunQueryDsl;
use rocket::State;
use rocket::http::Status;
use rocket_dyn_templates::Template;
use types::models::IoTDevice;
use types::schema::iot_devices;

#[get("/")]
pub(crate) async fn page(db: &State<DbPool>) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let devices = iot_devices::table.load::<IoTDevice>(&mut conn).unwrap(); // TODO where
}
