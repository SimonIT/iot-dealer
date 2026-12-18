#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(feature = "std")]
use crate::models::IoTDevice;
use alloc::vec::Vec;
use core::net::IpAddr;
use core::net::SocketAddr;
use serde::{Deserialize, Serialize};

/// UDP port of the CoAP servers of the distribution server and the IoT devices.
pub const COAP_PORT: u16 = 5683;
/// UDP port the IoT devices' WireGuard listens on. The distribution server tells the devices to use
/// it, and the challenge containers expect their IoT device peers there.
pub const IOT_DEVICE_WG_PORT: u16 = 51820;

/// Styles shared by the web pages of the distribution server and the challenge containers, served
/// by both at `/common.css`.
pub const COMMON_CSS: &str = include_str!("../../static/common.css");

#[cfg(feature = "std")]
pub mod models;
#[cfg(feature = "std")]
pub mod schema;

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct ContainerUpRequest {
    /// The short Docker container ID
    pub container_id: String,
    pub wg: [u8; 32],
}

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct ContainerUpResponse {
    pub iot_devices: Vec<IoTDevice>,
    /// UDP port of the dealer's WireGuard relay, the endpoint of all IoT devices and players.
    pub relay_port: u16,
    /// The container's address in the tunnel. The tunnel is either IPv4 or IPv6, like the
    /// dealer's `WG_NETWORK`.
    pub wg_ip: IpAddr,
    /// Prefix length of the tunnel network.
    pub wg_prefix_len: u8,
    /// GZ::CTF team the container was started for. Only its members may log in at the container.
    pub team_id: i32,
    /// Base URL of GZ::CTF, where the container checks the players' logins.
    pub gzctf_url: String,
}

/// Asks the dealer to relay the WireGuard of a player to the container.
#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct AddPlayerRequest {
    /// The short Docker container ID
    pub container_id: String,
    /// The player's WireGuard public key.
    pub wg: [u8; 32],
}

#[cfg(feature = "std")]
#[derive(Serialize, Deserialize)]
pub struct AddPlayerResponse {
    /// UDP port of the dealer's WireGuard relay, for the container and the player. All peers share
    /// it.
    pub relay_port: u16,
    /// Host the players reach the relay at, if it differs from the container's
    /// `DISTRIBUTION_HOST`.
    pub public_host: Option<String>,
}

/// Joins `host` and `port` like `SocketAddr`'s `Display` does, so an IPv6 address is bracketed.
/// `host` may also be a domain name or an IPv4 address.
#[cfg(feature = "std")]
pub fn host_port(host: &str, port: impl core::fmt::Display) -> alloc::string::String {
    match host.parse::<core::net::Ipv6Addr>() {
        Ok(ip) => alloc::format!("[{ip}]:{port}"),
        Err(_) => alloc::format!("{host}:{port}"),
    }
}

/// Derives a per-container DTLS pre-shared key from a shared master secret and the container's
/// Docker ID. Both the dealer and the challenge container call this with the same inputs.
#[cfg(feature = "dtls")]
pub fn derive_psk(master_secret: &[u8], container_id: &str) -> [u8; 32] {
    use hkdf::Hkdf;
    use sha2::Sha256;

    let hkdf = Hkdf::<Sha256>::new(None, master_secret);
    let mut psk = [0u8; 32];
    hkdf.expand(container_id.as_bytes(), &mut psk)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    psk
}

/// The state of an IoT device's VM, as the device answers `POST /connect` and `GET /vm/status`.
#[derive(
    Serialize,
    minicbor::Encode,
    minicbor::Decode,
    minicbor::CborLen,
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
)]
pub enum VmStatus {
    /// No program was uploaded.
    #[n(0)]
    NoProgram,
    /// The upload stopped after this many bytes, so the program isn't started.
    #[n(1)]
    Incomplete(#[n(0)] u32),
    /// A complete program, not started yet.
    #[n(2)]
    Stopped,
    #[n(3)]
    Running,
    /// Starting the program failed, e.g. because it was built for another interface or doesn't
    /// fit into the device's memory.
    #[n(4)]
    StartFailed,
    /// The program crashed and was stopped.
    #[n(5)]
    Crashed,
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
    /// Tunnel addresses of all IoT devices of the container, this one included, in the same
    /// order for every device. Their capsules can send each other requests.
    #[n(4)]
    #[cbor(with = "ip_addrs_cbor")]
    pub devices: Vec<IpAddr>,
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

/// A list of IP addresses, each encoded like [`ip_addr_cbor`].
mod ip_addrs_cbor {
    use crate::ip_addr_cbor;
    use alloc::vec::Vec;
    use core::net::IpAddr;
    use minicbor::decode::{self, Decoder};
    use minicbor::encode::{self, Encoder, Write};

    pub fn encode<Ctx, W: Write>(
        ips: &[IpAddr],
        e: &mut Encoder<W>,
        ctx: &mut Ctx,
    ) -> Result<(), encode::Error<W::Error>> {
        e.array(ips.len() as u64)?;
        for ip in ips {
            ip_addr_cbor::encode(ip, e, ctx)?;
        }
        Ok(())
    }

    pub fn decode<Ctx>(d: &mut Decoder<'_>, ctx: &mut Ctx) -> Result<Vec<IpAddr>, decode::Error> {
        d.array_iter_with::<Ctx, IpAddrCbor>(ctx)?
            .map(|ip| ip.map(|IpAddrCbor(ip)| ip))
            .collect()
    }

    struct IpAddrCbor(IpAddr);

    impl<'b, Ctx> minicbor::Decode<'b, Ctx> for IpAddrCbor {
        fn decode(d: &mut Decoder<'b>, ctx: &mut Ctx) -> Result<Self, decode::Error> {
            ip_addr_cbor::decode(d, ctx).map(IpAddrCbor)
        }
    }
}

mod socket_addr_cbor {
    use crate::ip_addr_cbor;
    use core::net::IpAddr;
    use core::net::SocketAddr;
    use minicbor::decode::{self, Decoder};
    use minicbor::encode::{self, Encoder, Write};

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
