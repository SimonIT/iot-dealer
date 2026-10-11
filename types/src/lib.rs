#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(feature = "std")]
extern crate alloc;

#[cfg(feature = "std")]
use crate::models::IoTDevice;
#[cfg(feature = "std")]
use alloc::vec::Vec;
use core::net::IpAddr;
use core::net::SocketAddr;
use serde::{Deserialize, Serialize};

#[cfg(feature = "std")]
pub mod models;
#[cfg(feature = "std")]
pub mod schema;

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct ContainerUpRequest {
    /// The short docker container id
    pub container_id: String,
    pub wg: [u8; 32],
}

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct ContainerUpResponse {
    pub iot_devices: Vec<IoTDevice>,
    pub wg_ip: IpAddr,
    pub endpoint: String,
}

#[derive(Serialize, minicbor::Encode, minicbor::Decode)]
pub struct IoTDeviceConnection {
    #[n(0)]
    pub wg_public_key: [u8; 32],
    #[n(1)]
    #[cbor(with = "ip_addr_cbor")]
    pub wg_ip: IpAddr,
    #[n(2)]
    pub wg_port: u16,
    #[n(3)]
    #[cbor(with = "socket_addr_cbor")]
    pub endpoint: SocketAddr,
}

/// `core::net::IpAddr` has no built-in minicbor support, so it is (de)serialized here as its raw
/// octets: 4 bytes for IPv4, 16 bytes for IPv6.
pub mod ip_addr_cbor {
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

mod socket_addr_cbor {
    use crate::ip_addr_cbor;
    use core::net::SocketAddr;
    use minicbor::decode::{self, Decoder};
    use minicbor::encode::{self, Encoder, Write};
    use core::net::IpAddr;

    pub fn encode<Ctx, W: Write>(
        socket: &SocketAddr,
        e: &mut Encoder<W>,
        _ctx: &mut Ctx,
    ) -> Result<(), encode::Error<W::Error>> {
        let (ip, port) = match socket {
            SocketAddr::V4(v4) => (IpAddr::V4(*v4.ip()), v4.port()),
            SocketAddr::V6(v6) => (IpAddr::V6(*v6.ip()), v6.port()),
        };
        ip_addr_cbor::encode(&ip, e, _ctx)?;
        e.u16(port)?;
        Ok(())
    }

    pub fn decode<Ctx>(d: &mut Decoder<'_>, _ctx: &mut Ctx) -> Result<SocketAddr, decode::Error> {
        let ip = ip_addr_cbor::decode(d, _ctx)?;
        let port = d.u16()?;
        Ok(SocketAddr::new(ip, port))
    }
}
