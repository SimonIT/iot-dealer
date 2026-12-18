use crate::description;
use crate::utils::{convert_error, find_container};
use crate::web_server::login::Admin;
use crate::web_server::payloads::{challenge_context, challenge_redirect, flash_context};
use crate::{DbPool, GZCTF_CONF};
use diesel::result::Error as DieselError;
use diesel::{Connection, OptionalExtension};
use diesel::QueryDsl;
use diesel::{ExpressionMethods, RunQueryDsl};
use gzctf_server_api::apis::admin_api::admin_instances;
use rocket::State;
use rocket::form::{Contextual, Form};
use rocket::http::Status;
use rocket::request::FlashMessage;
use rocket::response::{Flash, Redirect};
use rocket_dyn_templates::{Template, context};
use types::models::{Challenge, Container};
use types::schema::{challenge_payloads, challenges, containers};

/// The challenge's page. Only its running containers are listed, unless `all` is set.
#[get("/challenge/<challenge_id>?<all>")]
pub(crate) async fn page(
    _admin: Admin,
    challenge_id: i32,
    all: Option<bool>,
    db: &State<DbPool>,
    flash: Option<FlashMessage<'_>>,
) -> Result<Template, Status> {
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

    let devices_online = description::count_online(&mut conn);

    let (assignments, payloads) = match challenge_context(&mut conn, challenge_id) {
        Ok(context) => context,
        Err(e) => {
            error!("Unable to load payloads of challenge {challenge_id}: {e}");
            return Err(Status::InternalServerError);
        }
    };
    // `FlashMessage` isn't `Send`, so it can't be held across the request to GZ::CTF.
    let flash = flash.map(flash_context);

    let instances = match admin_instances(&GZCTF_CONF).await {
        Ok(instances) => instances.data,
        Err(e) => return convert_error(e),
    };

    // GZ::CTF only lists running instances, so a container without one has been stopped.
    let all = all.unwrap_or(false);
    let containers = containers
        .iter()
        .map(|container| (container, find_container(&instances, &container.id)))
        .filter(|(container, instance)| {
            all || (instance.is_some() && container.stopped_at.is_none())
        })
        .collect::<Vec<_>>();

    Ok(Template::render(
        "challenge",
        context! {
            challenge: cc,
            containers: containers,
            all: all,
            assignments: assignments,
            payloads: payloads,
            devices_online: devices_online,
            flash: flash,
        },
    ))
}

#[derive(FromForm)]
pub(crate) struct SettingsForm {
    #[field(validate = range(1..))]
    num_iot_devices: i32,
}

/// Changes the challenge's settings. Running containers keep the devices they were given, the
/// new settings apply to containers started afterwards.
#[post("/challenge/<challenge_id>/settings", data = "<form>")]
pub(crate) fn settings(
    _admin: Admin,
    challenge_id: i32,
    db: &State<DbPool>,
    form: Form<Contextual<'_, SettingsForm>>,
) -> Flash<Redirect> {
    let redirect = challenge_redirect(challenge_id);
    let Some(settings) = &form.value else {
        let errors: Vec<String> = form.context.errors().map(|e| e.to_string()).collect();
        return Flash::error(redirect, format!("Invalid settings: {}", errors.join(", ")));
    };

    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let saved = diesel::update(challenges::table.find(challenge_id))
        .set(challenges::num_iot_devices.eq(settings.num_iot_devices))
        .execute(&mut conn)
        .and_then(|updated| {
            if updated == 0 {
                return Ok(None);
            }
            challenge_payloads::table
                .filter(challenge_payloads::challenge_id.eq(challenge_id))
                .select(diesel::dsl::sum(challenge_payloads::count))
                .first::<Option<i64>>(&mut conn)
                .optional()
                .map(|total| Some(total.flatten().unwrap_or_default()))
        });
    match saved {
        Ok(None) => Flash::error(redirect, "Challenge not found."),
        Ok(Some(total)) if total > i64::from(settings.num_iot_devices) => Flash::warning(
            redirect,
            format!(
                "Saved, but the programs need {total} IoT devices and the challenge only has {}. \
                 The last programs won't run.",
                settings.num_iot_devices
            ),
        ),
        Ok(Some(_)) => Flash::success(
            redirect,
            "Settings saved. They apply to containers started from now on.",
        ),
        Err(e) => {
            error!("Unable to save settings of challenge {challenge_id}: {e}");
            Flash::error(redirect, format!("Unable to save settings: {e}"))
        }
    }
}

/// Removes the challenge and which programs it runs; the programs stay uploaded. Running
/// containers keep their devices until they stop, but new containers of the challenge are refused.
/// Its containers are kept for their history.
#[post("/challenge/<challenge_id>/delete")]
pub(crate) fn delete(_admin: Admin, challenge_id: i32, db: &State<DbPool>) -> Flash<Redirect> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let deleted = conn.transaction::<_, DieselError, _>(|conn| {
        let game_id = challenges::table
            .find(challenge_id)
            .select(challenges::game_id)
            .first::<i32>(conn)
            .optional()?;
        diesel::delete(
            challenge_payloads::table.filter(challenge_payloads::challenge_id.eq(challenge_id)),
        )
        .execute(conn)?;
        diesel::delete(challenges::table.find(challenge_id)).execute(conn)?;
        Ok(game_id)
    });
    match deleted {
        Ok(Some(game_id)) => Flash::success(
            Redirect::to(uri!(crate::web_server::game::page(game_id))),
            format!("Challenge {challenge_id} removed."),
        ),
        Ok(None) => Flash::error(
            Redirect::to(uri!(crate::web_server::index::page)),
            "Challenge not found.",
        ),
        Err(e) => {
            error!("Unable to remove challenge {challenge_id}: {e}");
            Flash::error(
                challenge_redirect(challenge_id),
                format!("Unable to remove challenge: {e}"),
            )
        }
    }
}
