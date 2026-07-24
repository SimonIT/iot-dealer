use crate::GZCTF_CONF;
use anyhow::{Context, Result};
use gzctf_server_api::apis::admin_api::admin_instances;
use gzctf_server_api::models::ContainerInstanceModel;

pub async fn get_container_by_id(container_id: &str) -> Result<ContainerInstanceModel> {
    let instances = admin_instances(&GZCTF_CONF).await?;
    instances
        .data
        .iter()
        .find(|i| {
            i.container_id
                .as_ref()
                .map(|id| id.starts_with(container_id))
                .unwrap_or_default()
        })
        .cloned()
        .with_context(|| "Container not found")
}
