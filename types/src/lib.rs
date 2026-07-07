#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate alloc;

#[cfg(feature = "std")]
use crate::models::IoTDevice;
#[cfg(feature = "std")]
use alloc::vec::Vec;
use core::net::IpAddr;
use serde::{Deserialize, Serialize};

#[cfg(feature = "std")]
pub mod models;
#[cfg(feature = "std")]
pub mod schema;

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct ContainerUpRequest {
    pub container_id: i32,
    pub wg: [u8; 32],
    pub iot_device_number: usize,
}

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct ContainerUpResponse {
    pub iot_devices: Vec<IoTDevice>,
    pub wg_ip: IpAddr,
}

#[derive(Serialize)]
pub struct IoTDeviceConnection {
    pub wg_public_key: [u8; 32],
    pub wg_ip: IpAddr,
    pub endpoint_ip: IpAddr,
    pub endpoint_port: u16,
}
