//! Logs users in with their GZ::CTF accounts.

use crate::GZCTF_CONF;
use gzctf_server_api::apis::Error;
use gzctf_server_api::apis::account_api::{account_log_in, account_log_out, account_profile};
use gzctf_server_api::apis::configuration::Configuration;
use gzctf_server_api::models::{LoginModel, Role};

/// A user who logged in at GZ::CTF.
pub(crate) struct GzUser {
    pub(crate) user_name: String,
    pub(crate) role: Role,
}

#[derive(Debug)]
pub(crate) enum LoginError {
    /// GZ::CTF rejected the user name or password.
    InvalidCredentials,
    /// GZ::CTF could not be asked.
    Unavailable,
}

/// Logs in at GZ::CTF as `user_name` in a session of its own, so the dealer's admin session is not
/// touched, and reads the user's role.
pub(crate) async fn gzctf_login(user_name: &str, password: &str) -> Result<GzUser, LoginError> {
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .map_err(|e| {
            error!("Failed to build HTTP client: {e}");
            LoginError::Unavailable
        })?;
    let conf = Configuration {
        base_path: GZCTF_CONF.base_path.clone(),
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
            Error::ResponseError(ref content) if content.status.is_client_error() => {
                LoginError::InvalidCredentials
            }
            e => {
                error!("Login of {user_name} at GZ::CTF failed: {e}");
                LoginError::Unavailable
            }
        });
    }

    let user = read_user(&conf).await;
    if let Err(e) = account_log_out(&conf).await {
        warn!("Logout of {user_name} from GZ::CTF failed: {e}");
    }
    user
}

async fn read_user(conf: &Configuration) -> Result<GzUser, LoginError> {
    let profile = account_profile(conf).await.map_err(|e| {
        error!("Failed to read profile from GZ::CTF: {e}");
        LoginError::Unavailable
    })?;
    Ok(GzUser {
        user_name: profile.user_name.flatten().unwrap_or_default(),
        role: profile.role.unwrap_or(Role::Banned),
    })
}
