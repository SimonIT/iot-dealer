//! Pages to upload the WebAssembly capsules (`.cwasm`) the IoT devices run, and to choose which
//! of them a challenge's devices run.

use crate::DbPool;
use crate::web_server::login::Admin;
use diesel::prelude::*;
use diesel::result::Error as DieselError;
use rocket::State;
use rocket::form::{self, Context, Contextual, Form};
use rocket::fs::TempFile;
use rocket::http::Status;
use rocket::request::FlashMessage;
use rocket::response::{Flash, Redirect};
use rocket::tokio::io::AsyncReadExt;
use rocket_dyn_templates::{Template, context};
use serde::Serialize;
use types::models::{Challenge, ChallengePayload, NewPayload};
use types::schema::{challenge_payloads, challenges, payloads};

/// Largest program accepted, also the upload limit set in `rocket_main`.
pub(crate) const MAX_PROGRAM_SIZE: &str = "16 MiB";

diesel::define_sql_function! {
    /// SQLite's `length`, the size of a blob in bytes.
    fn length(x: diesel::sql_types::Binary) -> diesel::sql_types::Integer;
}

/// A payload without its program, for listing.
#[derive(Queryable, Serialize)]
pub(crate) struct PayloadInfo {
    id: i32,
    name: String,
    size: i32,
}

/// The payloads with their program's size, ordered like they are assigned to devices.
pub(crate) fn payload_infos(conn: &mut SqliteConnection) -> QueryResult<Vec<PayloadInfo>> {
    payloads::table
        .order(payloads::id)
        .select((payloads::id, payloads::name, length(payloads::data)))
        .load(conn)
}

#[derive(FromForm)]
pub(crate) struct PayloadForm<'r> {
    /// Falls back to the file's name.
    name: String,
    #[field(validate = len(1..))]
    program: TempFile<'r>,
}

/// A challenge using a payload, for listing.
#[derive(Queryable, Serialize)]
struct Usage {
    payload_id: i32,
    challenge_id: i32,
    count: i32,
}

#[get("/payloads")]
pub(crate) fn page(_admin: Admin, db: &State<DbPool>, flash: Option<FlashMessage<'_>>) -> Template {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let payloads = payload_infos(&mut conn).unwrap_or_else(|e| {
        error!("Unable to load payloads: {e}");
        vec![]
    });
    let usages = challenge_payloads::table
        .order(challenge_payloads::challenge_id)
        .select((
            challenge_payloads::payload_id,
            challenge_payloads::challenge_id,
            challenge_payloads::count,
        ))
        .load::<Usage>(&mut conn)
        .unwrap_or_else(|e| {
            error!("Unable to load payload usages: {e}");
            vec![]
        });
    Template::render(
        "payloads",
        context! {
            payloads: payloads,
            usages: usages,
            flash: flash.map(flash_context),
        },
    )
}

/// A flash message as `(kind, message)` for the `flash` macro, the kind being `success`,
/// `warning` or `error`.
pub(crate) fn flash_context(flash: FlashMessage<'_>) -> (String, String) {
    (flash.kind().to_string(), flash.message().to_string())
}

/// The name of an uploaded program, its file name without extension.
pub(crate) fn program_name(file: &TempFile<'_>) -> String {
    file.name().unwrap_or("program").to_string()
}

/// The content of an uploaded program.
pub(crate) async fn read_program(file: &TempFile<'_>) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    file.open().await?.read_to_end(&mut data).await?;
    Ok(data)
}

fn render_upload(form: &Context) -> Template {
    Template::render(
        "add-payload",
        context! { form: form, max_size: MAX_PROGRAM_SIZE },
    )
}

#[get("/add-payload")]
pub(crate) fn upload_page(_admin: Admin) -> Template {
    render_upload(&Context::default())
}

#[post("/add-payload", data = "<form>")]
pub(crate) async fn upload(
    _admin: Admin,
    db: &State<DbPool>,
    mut form: Form<Contextual<'_, PayloadForm<'_>>>,
) -> Result<Redirect, (Status, Template)> {
    let Some(payload) = form.value.take() else {
        return Err((form.context.status(), render_upload(&form.context)));
    };

    let name = match payload.name.trim() {
        "" => program_name(&payload.program),
        name => name.to_string(),
    };
    let data = match read_program(&payload.program).await {
        Ok(data) => data,
        Err(e) => {
            error!("Unable to read uploaded program: {e}");
            form.context.push_error(
                form::Error::validation(format!("Unable to read the program: {e}"))
                    .with_name("program"),
            );
            return Err((Status::InternalServerError, render_upload(&form.context)));
        }
    };

    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    match diesel::insert_into(payloads::table)
        .values(NewPayload { name, data })
        .execute(&mut conn)
    {
        Ok(_) => Ok(Redirect::to(uri!(page))),
        Err(e) => {
            error!("Unable to save payload: {e}");
            form.context.push_error(form::Error::validation(format!(
                "Unable to save program: {e}"
            )));
            Err((Status::InternalServerError, render_upload(&form.context)))
        }
    }
}

/// Deletes a payload, and with it its assignments to challenges.
#[post("/payload/<payload_id>/delete")]
pub(crate) fn delete(_admin: Admin, payload_id: i32, db: &State<DbPool>) -> Flash<Redirect> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let deleted = conn.transaction::<_, DieselError, _>(|conn| {
        diesel::delete(
            challenge_payloads::table.filter(challenge_payloads::payload_id.eq(payload_id)),
        )
        .execute(conn)?;
        diesel::delete(payloads::table.find(payload_id)).execute(conn)
    });
    match deleted {
        Ok(_) => Flash::success(Redirect::to(uri!(page)), "Program deleted."),
        Err(e) => {
            error!("Unable to delete payload {payload_id}: {e}");
            Flash::error(
                Redirect::to(uri!(page)),
                format!("Unable to delete program: {e}"),
            )
        }
    }
}

/// An assignment of a payload to a challenge, for listing.
#[derive(Queryable, Serialize)]
struct Assignment {
    payload_id: i32,
    name: String,
    size: i32,
    count: i32,
}

/// The payloads assigned to a challenge and all payloads to choose from, for the challenge page.
pub(crate) fn challenge_context(
    conn: &mut SqliteConnection,
    challenge_id: i32,
) -> QueryResult<(impl Serialize, impl Serialize)> {
    let assignments = challenge_payloads::table
        .inner_join(payloads::table)
        .filter(challenge_payloads::challenge_id.eq(challenge_id))
        .order(payloads::id)
        .select((
            payloads::id,
            payloads::name,
            length(payloads::data),
            challenge_payloads::count,
        ))
        .load::<Assignment>(conn)?;
    Ok((assignments, payload_infos(conn)?))
}

#[derive(FromForm)]
pub(crate) struct AssignForm {
    payload_id: i32,
    #[field(validate = range(1..))]
    count: i32,
}

pub(crate) fn challenge_redirect(challenge_id: i32) -> Redirect {
    Redirect::to(uri!(crate::web_server::challenge::page(challenge_id, _)))
}

/// Runs a payload on `count` of the challenge's IoT devices, replacing its previous count.
#[post("/challenge/<challenge_id>/payloads", data = "<form>")]
pub(crate) fn assign(
    _admin: Admin,
    challenge_id: i32,
    db: &State<DbPool>,
    form: Form<Contextual<'_, AssignForm>>,
) -> Flash<Redirect> {
    let redirect = challenge_redirect(challenge_id);
    let Some(assignment) = &form.value else {
        let errors: Vec<String> = form.context.errors().map(|e| e.to_string()).collect();
        return Flash::error(
            redirect,
            format!("Invalid assignment: {}", errors.join(", ")),
        );
    };

    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let challenge = challenges::table
        .find(challenge_id)
        .first::<Challenge>(&mut conn)
        .optional();
    let challenge = match challenge {
        Ok(Some(challenge)) => challenge,
        Ok(None) => return Flash::error(redirect, "Challenge not found."),
        Err(e) => return Flash::error(redirect, format!("Unable to load challenge: {e}")),
    };

    let row = ChallengePayload {
        challenge_id,
        payload_id: assignment.payload_id,
        count: assignment.count,
    };
    let saved = diesel::insert_into(challenge_payloads::table)
        .values(&row)
        .on_conflict((
            challenge_payloads::challenge_id,
            challenge_payloads::payload_id,
        ))
        .do_update()
        .set(challenge_payloads::count.eq(row.count))
        .execute(&mut conn)
        .and_then(|_| {
            challenge_payloads::table
                .filter(challenge_payloads::challenge_id.eq(challenge_id))
                .select(diesel::dsl::sum(challenge_payloads::count))
                .first::<Option<i64>>(&mut conn)
        });
    match saved {
        Ok(total) if total.unwrap_or_default() > i64::from(challenge.num_iot_devices) => {
            Flash::warning(
                redirect,
                format!(
                    "Saved, but the programs need {} IoT devices and the challenge only has {}. \
                     The last programs won't run.",
                    total.unwrap_or_default(),
                    challenge.num_iot_devices
                ),
            )
        }
        Ok(_) => Flash::success(redirect, "Program saved."),
        Err(e) => {
            error!("Unable to assign payload to challenge {challenge_id}: {e}");
            Flash::error(redirect, format!("Unable to assign program: {e}"))
        }
    }
}

#[post("/challenge/<challenge_id>/payloads/<payload_id>/delete")]
pub(crate) fn unassign(
    _admin: Admin,
    challenge_id: i32,
    payload_id: i32,
    db: &State<DbPool>,
) -> Flash<Redirect> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let redirect = challenge_redirect(challenge_id);
    match diesel::delete(challenge_payloads::table.find((challenge_id, payload_id)))
        .execute(&mut conn)
    {
        Ok(_) => Flash::success(redirect, "Program removed."),
        Err(e) => {
            error!("Unable to unassign payload {payload_id} from challenge {challenge_id}: {e}");
            Flash::error(redirect, format!("Unable to remove program: {e}"))
        }
    }
}
