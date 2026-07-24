use crate::{DbPool, GZCTF_CONF};
use diesel_async::RunQueryDsl;
use gzctf_server_api::apis::Error;
use gzctf_server_api::apis::game_api::{GameGamesError, game_games};
use gzctf_server_api::models::ArrayResponseOfBasicGameInfoModel;
use rocket::State;
use rocket::http::Status;
use rocket_dyn_templates::{Template, context};
use types::models::IoTDevice;
use types::schema::iot_devices;

#[get("/")]
pub(crate) async fn page(db: &State<DbPool>) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let devices = iot_devices::table.load::<IoTDevice>(&mut conn).unwrap();
    match game_games(GZCTF_CONF, None, None).await {
        Ok(games) => {
            games.data;
            Template::render(
                "index",
                context! {
                    devices: devices
                },
            )
        }
        Err(e) => {
            let status = match e {
                Error::ResponseError(ref content) => match content.status.as_u16() {
                    400 => Status::BadRequest,
                    401 => Status::Unauthorized,
                    403 => Status::Forbidden,
                    404 => Status::NotFound,
                    500 => Status::InternalServerError,
                    503 => Status::ServiceUnavailable,
                    _ => Status::InternalServerError,
                },
                _ => Status::InternalServerError,
            };
            Err(status)
        }
    }
}
