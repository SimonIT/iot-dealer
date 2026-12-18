use crate::utils::convert_error;
use crate::web_server::login::Admin;
use crate::web_server::payloads::flash_context;
use crate::{DbPool, GZCTF_CONF};
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use gzctf_server_api::apis::edit_api::edit_get_game_challenges;
use gzctf_server_api::models::ChallengeInfoModel;
use rocket::State;
use rocket::http::Status;
use rocket::request::FlashMessage;
use rocket_dyn_templates::{Template, context};
use std::collections::HashMap;
use types::models::Challenge;
use types::schema::challenges;

#[get("/game/<game_id>")]
pub(crate) async fn page(
    _admin: Admin,
    game_id: i32,
    db: &State<DbPool>,
    flash: Option<FlashMessage<'_>>,
) -> Result<Template, Status> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    let challenges = challenges::table
        .filter(challenges::game_id.eq(game_id))
        .load::<Challenge>(&mut conn)
        .unwrap();
    // `FlashMessage` isn't `Send`, so it can't be held across the request to GZ::CTF.
    let flash = flash.map(flash_context);

    let ids = challenges
        .iter()
        .map(|challenge| (challenge.id, challenge))
        .collect::<HashMap<i32, &Challenge>>();

    let challenge_result = edit_get_game_challenges(&GZCTF_CONF, game_id).await;

    match challenge_result {
        Ok(challenge_infos) => {
            let c = challenge_infos
                .iter()
                .filter(|challenge| {
                    challenge
                        .id
                        .map(|id| ids.contains_key(&id))
                        .unwrap_or(false)
                })
                .map(|challenge| (challenge, *ids.get(&challenge.id.unwrap()).unwrap()))
                .collect::<Vec<(&ChallengeInfoModel, &Challenge)>>();

            Ok(Template::render(
                "game",
                context! {
                    challenges: c,
                    game_id: game_id,
                    flash: flash,
                },
            ))
        }
        Err(e) => convert_error(e),
    }
}
