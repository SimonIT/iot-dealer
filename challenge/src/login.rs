//! Players log in with their GZ::CTF account, which has to be in the team the container was
//! started for.

use crate::{Gzctf, SharedState};
use gzctf_server_api::apis::Error;
use gzctf_server_api::apis::account_api::{account_log_in, account_log_out, account_profile};
use gzctf_server_api::apis::configuration::Configuration;
use gzctf_server_api::apis::team_api::team_get_teams_info;
use gzctf_server_api::models::{LoginModel, Role};
use rocket::State;
use rocket::form::Form;
use rocket::http::{Cookie, CookieJar, SameSite, Status};
use rocket::request::{FromRequest, Outcome};
use rocket::response::Redirect;
use rocket::time::Duration;
use rocket::{Request, uri};
use rocket_dyn_templates::{Template, context};
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION_COOKIE: &str = "player";
/// How long a login is valid. GZ::CTF is asked again afterwards, so a player who left the team is
/// locked out.
const SESSION_DURATION: Duration = Duration::hours(12);

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System time before Unix epoch")
        .as_secs() as i64
}

/// A player of the container's team logged in. Requests without one are answered with 401,
/// which [`unauthorized`] redirects to the login page.
pub struct Player {
    pub user_name: String,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Player {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        // The private cookie is encrypted and authenticated, so its content can be trusted.
        let session = request
            .cookies()
            .get_private(SESSION_COOKIE)
            .and_then(|cookie| {
                let (expires, user_name) = cookie.value().split_once(':')?;
                (expires.parse::<i64>().ok()? > now()).then(|| user_name.to_owned())
            });
        match session {
            Some(user_name) => Outcome::Success(Player { user_name }),
            None => Outcome::Error((Status::Unauthorized, ())),
        }
    }
}

fn render(user_name: &str, error: Option<&str>) -> Template {
    Template::render("login", context! { user_name: user_name, error: error })
}

#[get("/login")]
pub fn page() -> Template {
    render("", None)
}

#[derive(FromForm)]
pub struct LoginForm<'r> {
    user_name: &'r str,
    password: &'r str,
}

type LoginFailure = (Status, &'static str);

const UNAVAILABLE: LoginFailure = (Status::ServiceUnavailable, "GZ::CTF ist nicht erreichbar.");

/// Logs in at GZ::CTF and checks that the account may use this container: it is in the
/// container's team or a GZ::CTF admin. Returns the user name.
async fn verify(gzctf: &Gzctf, user_name: &str, password: &str) -> Result<String, LoginFailure> {
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .map_err(|e| {
            error!("Failed to build HTTP client: {e}");
            UNAVAILABLE
        })?;
    let conf = Configuration {
        base_path: gzctf.url.trim_end_matches('/').to_owned(),
        user_agent: None,
        client,
        ..Default::default()
    };

    if let Err(e) = account_log_in(
        &conf,
        LoginModel::new(user_name.to_owned(), password.to_owned()),
    )
    .await
    {
        return Err(match e {
            Error::ResponseError(ref content) if content.status.is_client_error() => (
                Status::Unauthorized,
                "Benutzername oder Passwort ist falsch.",
            ),
            e => {
                error!(
                    "Login of {user_name} at GZ::CTF ({}) failed: {e}",
                    conf.base_path
                );
                UNAVAILABLE
            }
        });
    }

    let result = check_team(&conf, gzctf.team_id).await;
    if let Err(e) = account_log_out(&conf).await {
        warn!("Logout of {user_name} from GZ::CTF failed: {e}");
    }
    result
}

async fn check_team(conf: &Configuration, team_id: i32) -> Result<String, LoginFailure> {
    let profile = account_profile(conf).await.map_err(|e| {
        error!("Failed to read profile from GZ::CTF: {e}");
        UNAVAILABLE
    })?;
    let user_name = profile.user_name.flatten().unwrap_or_default();
    let allowed = match profile.role.unwrap_or(Role::Banned) {
        Role::Banned => false,
        Role::Admin => true,
        Role::User | Role::Monitor => team_get_teams_info(conf)
            .await
            .map_err(|e| {
                error!("Failed to read teams from GZ::CTF: {e}");
                UNAVAILABLE
            })?
            .iter()
            .any(|team| team.id == Some(team_id)),
    };
    if !allowed {
        info!("{user_name} is not in team {team_id}");
        return Err((Status::Forbidden, "Du bist nicht im Team dieser Challenge."));
    }
    Ok(user_name)
}

#[post("/login", data = "<form>")]
pub async fn submit(
    state: &State<SharedState>,
    form: Form<LoginForm<'_>>,
    cookies: &CookieJar<'_>,
) -> Result<Redirect, (Status, Template)> {
    let fail = |(status, message): LoginFailure| (status, render(form.user_name, Some(message)));
    // The team is only known once the dealer answered the reservation.
    let gzctf = state.lock().await.gzctf.clone().ok_or_else(|| {
        fail((
            Status::ServiceUnavailable,
            "Die Challenge startet noch, bitte versuche es gleich noch einmal.",
        ))
    })?;
    let user_name = verify(&gzctf, form.user_name, form.password)
        .await
        .map_err(fail)?;

    info!("Player {user_name} logged in");
    let expires = now() + SESSION_DURATION.whole_seconds();
    cookies.add_private(
        Cookie::build((SESSION_COOKIE, format!("{expires}:{user_name}")))
            .http_only(true)
            // Lax, so following the link from GZ::CTF keeps the login, but forms of other sites
            // can't post with it.
            .same_site(SameSite::Lax)
            .max_age(SESSION_DURATION),
    );
    Ok(Redirect::to("/"))
}

#[post("/logout")]
pub fn logout(cookies: &CookieJar<'_>) -> Redirect {
    cookies.remove_private(SESSION_COOKIE);
    Redirect::to(uri!(page))
}

#[catch(401)]
pub fn unauthorized() -> Redirect {
    Redirect::to(uri!(page))
}
