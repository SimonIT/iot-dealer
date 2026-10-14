use crate::utils::convert_error;
use crate::{DbPool, GZCTF_CONF};
use diesel::result::{DatabaseErrorKind, Error as DieselError};
use diesel::{RunQueryDsl, insert_into};
use gzctf_server_api::apis::edit_api::edit_get_game_challenges;
use rocket::State;
use rocket::form::{self, Context, Contextual, Form};
use rocket::http::Status;
use rocket::response::Redirect;
use rocket_dyn_templates::tera::{Value, to_value};
use rocket_dyn_templates::{Template, context};
use types::models::Challenge;
use types::schema::challenges::dsl::challenges;

/// Takes the form context already serialized, because `Context` isn't `Sync` and can't be held
/// across the request to GZ::CTF.
async fn render(game_id: i32, form: Value) -> Result<Template, Status> {
    match edit_get_game_challenges(&GZCTF_CONF, game_id).await {
        Ok(c) => Ok(Template::render(
            "add-challenge",
            context! {
                challenges: c,
                game_id: game_id,
                form: form,
            },
        )),
        Err(e) => convert_error(e),
    }
}

fn form_value(form: &Context) -> Value {
    to_value(form).expect("Unable to serialize form context")
}

#[get("/game/<game_id>/add-challenge")]
pub(crate) async fn page(game_id: i32, db: &State<DbPool>) -> Result<Template, Status> {
    render(game_id, form_value(&Context::default())).await
}

/// The outer error is returned when the form itself can't be rendered, the inner one shows the
/// form again with the validation or database errors.
#[post("/game/<game_id>/add-challenge", data = "<form>")]
pub(crate) async fn submit(
    game_id: i32,
    db: &State<DbPool>,
    mut form: Form<Contextual<'_, Challenge>>,
) -> Result<Result<Redirect, (Status, Template)>, Status> {
    let Some(mut challenge) = form.value.take() else {
        let status = form.context.status();
        return Ok(Err((
            status,
            render(game_id, form_value(&form.context)).await?,
        )));
    };

    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    challenge.game_id = game_id;

    let status = match insert_into(challenges).values(challenge).execute(&mut conn) {
        Ok(_) => {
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
        render(game_id, form_value(&form.context)).await?,
    )))
}
