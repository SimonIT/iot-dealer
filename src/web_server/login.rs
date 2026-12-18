//! Only GZ::CTF admins may use the dealer's web interface.

use crate::auth::{LoginError, gzctf_login};
use gzctf_server_api::models::Role;
use rocket::form::Form;
use rocket::http::{Cookie, CookieJar, Method, SameSite, Status};
use rocket::request::{FromRequest, Outcome};
use rocket::response::Redirect;
use rocket::time::Duration;
use rocket::{Request, uri};
use rocket_dyn_templates::{Template, context};
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION_COOKIE: &str = "admin";
/// How long a login is valid. GZ::CTF is asked again afterwards, so a demoted admin is locked out.
const SESSION_DURATION: Duration = Duration::hours(12);

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System time before Unix epoch")
        .as_secs() as i64
}

/// A GZ::CTF admin logged in to the dealer. Requests without one are answered with 401, which
/// [`unauthorized`] redirects to the login page.
pub(crate) struct Admin {
    #[allow(dead_code)]
    pub(crate) user_name: String,
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for Admin {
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
            Some(user_name) => Outcome::Success(Admin { user_name }),
            None => Outcome::Error((Status::Unauthorized, ())),
        }
    }
}

/// Only paths of the dealer itself are followed after the login, not other sites.
fn local_path(next: Option<&str>) -> &str {
    match next {
        Some(next) if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') => {
            next
        }
        _ => "/",
    }
}

fn render(next: &str, user_name: &str, error: Option<&str>) -> Template {
    Template::render(
        "login",
        context! { next: next, user_name: user_name, error: error },
    )
}

#[get("/login?<next>")]
pub(crate) fn page(next: Option<&str>) -> Template {
    render(local_path(next), "", None)
}

#[derive(FromForm)]
pub(crate) struct LoginForm<'r> {
    user_name: &'r str,
    password: &'r str,
    next: Option<&'r str>,
}

#[post("/login", data = "<form>")]
pub(crate) async fn submit(
    form: Form<LoginForm<'_>>,
    cookies: &CookieJar<'_>,
) -> Result<Redirect, (Status, Template)> {
    let next = local_path(form.next);
    let fail = |status, message| Err((status, render(next, form.user_name, Some(message))));

    let user = match gzctf_login(form.user_name, form.password).await {
        Ok(user) => user,
        Err(LoginError::InvalidCredentials) => {
            return fail(Status::Unauthorized, "Invalid user name or password.");
        }
        Err(LoginError::Unavailable) => {
            return fail(Status::ServiceUnavailable, "GZ::CTF is not reachable.");
        }
    };
    if user.role != Role::Admin {
        info!("Login of {} refused, role is {}", user.user_name, user.role);
        return fail(Status::Forbidden, "Only GZ::CTF admins may use the dealer.");
    }

    info!("Admin {} logged in", user.user_name);
    let expires = now() + SESSION_DURATION.whole_seconds();
    cookies.add_private(
        Cookie::build((SESSION_COOKIE, format!("{expires}:{}", user.user_name)))
            .http_only(true)
            // Lax, so following a link to the dealer keeps the login, but forms of other sites
            // can't post with it.
            .same_site(SameSite::Lax)
            .max_age(SESSION_DURATION),
    );
    Ok(Redirect::to(next.to_owned()))
}

#[post("/logout")]
pub(crate) fn logout(cookies: &CookieJar<'_>) -> Redirect {
    cookies.remove_private(SESSION_COOKIE);
    Redirect::to(uri!(page(None::<&str>)))
}

/// Sends requests without a login to the login page, coming back to the requested page after.
#[catch(401)]
pub(crate) fn unauthorized(request: &Request) -> Redirect {
    // A form can't be posted again by a redirect, so its page is shown instead.
    let next = match request.method() {
        Method::Get => request.uri().to_string(),
        _ => "/".to_owned(),
    };
    Redirect::to(uri!(page(Some(next.as_str()))))
}
