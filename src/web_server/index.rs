use crate::reachability::with_reachability;
use crate::utils::convert_error;
use crate::web_server::login::Admin;
use crate::web_server::payloads::flash_context;
use crate::{DbPool, GZCTF_CONF};
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use gzctf_server_api::apis::game_api::game_games;
use rocket::State;
use rocket::http::Status;
use rocket::request::FlashMessage;
use rocket_dyn_templates::{Template, context};
use types::models::IoTDevice;
use types::schema::iot_devices;

#[get("/")]
pub(crate) async fn page(
    _admin: Admin,
    db: &State<DbPool>,
    flash: Option<FlashMessage<'_>>,
) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let devices = iot_devices::table
        .filter(iot_devices::reserved_id.is_null())
        .load::<IoTDevice>(&mut conn)
        .unwrap();
    match game_games(&GZCTF_CONF, None, None).await {
        Ok(games) => Ok(Template::render(
            "index",
            context! {
                games: games.data,
                devices: with_reachability(devices),
                flash: flash.map(flash_context),
            },
        )),
        Err(e) => convert_error(e),
    }
}
