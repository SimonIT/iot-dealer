use crate::models::IoTDevice;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub mod models;
pub mod schema;

#[derive(Serialize, Deserialize)]
pub struct ContainerUpRequest {
    pub container_id: i32,
    pub wg: [u8; 32],
    pub iot_device_number: usize,
}

#[derive(Serialize, Deserialize)]
pub struct ContainerUpResponse {
    pub iot_devices: Vec<IoTDevice>,
    pub wg_ip: IpAddr,
}
