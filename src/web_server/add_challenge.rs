use crate::utils::convert_error;
use crate::web_server::login::Admin;
use crate::web_server::payloads::{
    MAX_PROGRAM_SIZE, PayloadInfo, payload_infos, program_name, read_program,
};
use crate::{DbPool, GZCTF_CONF, description};
use diesel::result::{DatabaseErrorKind, Error as DieselError};
use diesel::{Connection, RunQueryDsl, insert_into};
use gzctf_server_api::apis::edit_api::edit_get_game_challenges;
use rocket::State;
use rocket::form::{self, Context, Contextual, Form};
use rocket::fs::TempFile;
use rocket::http::Status;
use rocket::response::Redirect;
use rocket_dyn_templates::tera::{Value, to_value};
use rocket_dyn_templates::{Template, context};
use std::collections::HashMap;
use types::models::{Challenge, ChallengePayload, NewPayload};
use types::schema::challenges::dsl::challenges;
use types::schema::{challenge_payloads, payloads};

#[derive(FromForm)]
pub(crate) struct ChallengeForm<'r> {
    id: i32,
    #[field(validate = range(1..))]
    num_iot_devices: i32,
    /// How many IoT devices run each existing program, by payload id. Programs left at 0 don't
    /// run.
    programs: HashMap<i32, i32>,
    /// Programs uploaded with the challenge.
    uploads: Vec<Upload<'r>>,
}

#[derive(FromForm)]
struct Upload<'r> {
    /// An empty file input, like the row the form starts with, uploads nothing.
    program: Option<TempFile<'r>>,
    #[field(default = 0)]
    count: i32,
}

/// The programs a new challenge runs, checked to fit its IoT devices.
struct Programs<'a, 'r> {
    /// Existing programs, ordered like the devices are given them.
    existing: Vec<ChallengePayload>,
    /// Uploaded programs and how many devices run them. They come after the existing ones,
    /// since they get higher ids.
    uploads: Vec<(&'a TempFile<'r>, i32)>,
}

impl<'r> ChallengeForm<'r> {
    /// The programs to run, or why they don't fit.
    fn programs(&self) -> Result<Programs<'_, 'r>, &'static str> {
        let uploads: Vec<(&TempFile<'r>, i32)> = self
            .uploads
            .iter()
            .filter_map(|u| match &u.program {
                Some(file) if file.len() > 0 => Some(Ok((file, u.count))),
                // A count without a file is a mistake, a row left empty is not.
                _ if u.count > 0 => Some(Err("choose a file for every program to upload")),
                _ => None,
            })
            .collect::<Result<_, _>>()?;

        let counts = self
            .programs
            .values()
            .chain(uploads.iter().map(|(_, count)| count));
        if counts.clone().any(|count| *count < 0) {
            return Err("device counts can't be negative");
        }
        let total: i64 = counts.map(|count| i64::from(*count)).sum();
        if total == 0 {
            return Err("choose or upload at least one program to run");
        }
        if total > i64::from(self.num_iot_devices) {
            return Err("the programs need more IoT devices than each container gets");
        }

        let mut existing: Vec<ChallengePayload> = self
            .programs
            .iter()
            .filter(|(_, count)| **count > 0)
            .map(|(payload_id, count)| ChallengePayload {
                challenge_id: self.id,
                payload_id: *payload_id,
                count: *count,
            })
            .collect();
        existing.sort_by_key(|a| a.payload_id);
        Ok(Programs { existing, uploads })
    }
}

/// Takes the form context already serialized, because `Context` isn't `Sync` and can't be held
/// across the request to GZ::CTF. `payloads` are loaded before for the same reason.
async fn render(game_id: i32, form: Value, payloads: Vec<PayloadInfo>) -> Result<Template, Status> {
    match edit_get_game_challenges(&GZCTF_CONF, game_id).await {
        Ok(c) => Ok(Template::render(
            "add-challenge",
            context! {
                challenges: c,
                game_id: game_id,
                form: form,
                payloads: payloads,
                max_size: MAX_PROGRAM_SIZE,
            },
        )),
        Err(e) => convert_error(e),
    }
}

fn load_payloads(db: &DbPool) -> Vec<PayloadInfo> {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    payload_infos(&mut conn).unwrap_or_else(|e| {
        error!("Unable to load payloads: {e}");
        vec![]
    })
}

fn form_value(form: &Context) -> Value {
    to_value(form).expect("Unable to serialize form context")
}

#[get("/game/<game_id>/add-challenge")]
pub(crate) async fn page(
    _admin: Admin,
    game_id: i32,
    db: &State<DbPool>,
) -> Result<Template, Status> {
    render(game_id, form_value(&Context::default()), load_payloads(db)).await
}

/// The outer error is returned when the form itself can't be rendered, the inner one shows the
/// form again with the validation or database errors.
#[post("/game/<game_id>/add-challenge", data = "<form>")]
pub(crate) async fn submit(
    _admin: Admin,
    game_id: i32,
    db: &State<DbPool>,
    mut form: Form<Contextual<'_, ChallengeForm<'_>>>,
) -> Result<Result<Redirect, (Status, Template)>, Status> {
    let Some(challenge) = form.value.take() else {
        let status = form.context.status();
        return Ok(Err((
            status,
            render(game_id, form_value(&form.context), load_payloads(db)).await?,
        )));
    };
    let programs = match challenge.programs() {
        Ok(programs) => programs,
        Err(message) => {
            form.context
                .push_error(form::Error::validation(message).with_name("programs"));
            return Ok(Err((
                Status::UnprocessableEntity,
                render(game_id, form_value(&form.context), load_payloads(db)).await?,
            )));
        }
    };

    // Read before the transaction, which can't wait for them.
    let mut uploads = Vec::with_capacity(programs.uploads.len());
    for (file, count) in &programs.uploads {
        match read_program(file).await {
            Ok(data) => uploads.push((program_name(file), data, *count)),
            Err(e) => {
                error!("Unable to read uploaded program: {e}");
                form.context.push_error(
                    form::Error::validation(format!("Unable to read the program: {e}"))
                        .with_name("programs"),
                );
                return Ok(Err((
                    Status::InternalServerError,
                    render(game_id, form_value(&form.context), load_payloads(db)).await?,
                )));
            }
        }
    }
    let mut assignments = programs.existing;

    let saved = {
        let mut conn = db
            .get()
            .expect("Failed to get database connection from pool");
        conn.transaction::<_, DieselError, _>(|conn| {
            insert_into(challenges)
                .values(Challenge {
                    id: challenge.id,
                    game_id,
                    num_iot_devices: challenge.num_iot_devices,
                })
                .execute(conn)?;
            for (name, data, count) in uploads {
                let payload_id = insert_into(payloads::table)
                    .values(NewPayload { name, data })
                    .returning(payloads::id)
                    .get_result(conn)?;
                if count > 0 {
                    assignments.push(ChallengePayload {
                        challenge_id: challenge.id,
                        payload_id,
                        count,
                    });
                }
            }
            insert_into(challenge_payloads::table)
                .values(&assignments)
                .execute(conn)
        })
    };

    let status = match saved {
        Ok(_) => {
            let pool = db.inner().clone();
            tokio::task::spawn(async move { description::update_all(&pool).await });
            return Ok(Ok(Redirect::to(uri!(crate::web_server::game::page(
                game_id
            )))));
        }
        Err(DieselError::DatabaseError(DatabaseErrorKind::UniqueViolation, _)) => {
            form.context.push_error(
                form::Error::validation("this challenge has already been added").with_name("id"),
            );
            Status::Conflict
        }
        Err(e) => {
            error!("Unable to save challenge: {e}");
            form.context.push_error(form::Error::validation(format!(
                "Unable to save challenge: {e}"
            )));
            Status::InternalServerError
        }
    };
    Ok(Err((
        status,
        render(game_id, form_value(&form.context), load_payloads(db)).await?,
    )))
}
