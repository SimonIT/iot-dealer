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

#[derive(Serialize, minicbor::Encode, minicbor::Decode)]
pub struct IoTDeviceConnection {
    #[n(0)]
    pub wg_public_key: [u8; 32],
    #[n(1)]
    #[cbor(with = "ip_addr_cbor")]
    pub wg_ip: IpAddr,
    #[n(2)]
    #[cbor(with = "ip_addr_cbor")]
    pub endpoint_ip: IpAddr,
    #[n(3)]
    pub endpoint_port: u16,
}

/// `core::net::IpAddr` has no built-in minicbor support, so it is (de)serialized here as its raw
/// octets: 4 bytes for IPv4, 16 bytes for IPv6.
mod ip_addr_cbor {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use minicbor::decode::{self, Decoder};
    use minicbor::encode::{self, Encoder, Write};

    pub fn encode<Ctx, W: Write>(
        ip: &IpAddr,
        e: &mut Encoder<W>,
        _ctx: &mut Ctx,
    ) -> Result<(), encode::Error<W::Error>> {
        match ip {
            IpAddr::V4(v4) => e.bytes(&v4.octets())?,
            IpAddr::V6(v6) => e.bytes(&v6.octets())?,
        };
        Ok(())
    }

    pub fn decode<Ctx>(d: &mut Decoder<'_>, _ctx: &mut Ctx) -> Result<IpAddr, decode::Error> {
        let bytes = d.bytes()?;
        match bytes.len() {
            4 => {
                let mut octets = [0u8; 4];
                octets.copy_from_slice(bytes);
                Ok(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            16 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Ok(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => Err(decode::Error::message("invalid IP address length")),
        }
    }
}
