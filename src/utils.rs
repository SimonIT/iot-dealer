use crate::GZCTF_CONF;
use anyhow::{Context, Result};
use gzctf_server_api::apis::Error;
use gzctf_server_api::apis::admin_api::admin_instances;
use gzctf_server_api::models::ContainerInstanceModel;
use log::error;
use rocket::http::Status;
use rocket_dyn_templates::Template;

pub fn convert_error<T>(e: Error<T>) -> std::result::Result<Template, Status> {
    let status = match e {
        Error::ResponseError(ref content) => {
            error!("{}: {}", content.status, content.content);
            match content.status.as_u16() {
                400 => Status::BadRequest,
                401 => Status::Unauthorized,
                403 => Status::Forbidden,
                404 => Status::NotFound,
                500 => Status::InternalServerError,
                503 => Status::ServiceUnavailable,
                _ => Status::InternalServerError,
            }
        }
        _ => {
            error!("{}", e);
            Status::InternalServerError
        }
    };
    Err(status)
}

/// GZ::CTF and the container may report the Docker ID in different lengths, so it's matched by prefix.
pub fn find_container<'a>(
    instances: &'a [ContainerInstanceModel],
    container_id: &str,
) -> Option<&'a ContainerInstanceModel> {
    instances.iter().find(|i| {
        i.container_id
            .as_ref()
            .map(|id| id.starts_with(container_id))
            .unwrap_or_default()
    })
}

pub async fn get_container_by_id(container_id: &str) -> Result<ContainerInstanceModel> {
    let instances = admin_instances(&GZCTF_CONF).await?;
    find_container(&instances.data, container_id)
        .cloned()
        .with_context(|| "Container not found")
}
