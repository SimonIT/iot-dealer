//! Picks the WireGuard backend at runtime.
//!
//! With `CAP_NET_ADMIN` the container can create a real WireGuard interface, so `wg_netmanager`
//! drives it through `ip` and `wg`. Without it, [`UserspaceDevice`] implements the same
//! [`WireguardDevice`] trait on top of the boringtun [`Router`], so callers do not need to know
//! which one they got. Only the trait's `set_ip` is IPv4-only, so addresses are set with
//! [`set_ip`] instead. Set `WG_BACKEND=kernel` or `WG_BACKEND=userspace` to override the detection.

use crate::wg_router::{MAX_PACKET, Outgoing, PeerConfig, Router, SharedRouter};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use boringtun::device::peer::AllowedIP;
use boringtun::x25519::{PublicKey, StaticSecret};
use ipnet::{IpNet, Ipv4Net};
use rocket::tokio;
use rocket::tokio::net::UdpSocket;
use rocket::tokio::task::JoinHandle;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::env;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::process::Command;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use wg_config_file::ConfigurationFile;
use wg_netmanager::error::BoxResult;
use wg_netmanager::wg_dev::WireguardDevice;
use wg_netmanager::{Arch, Architecture};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// Kernel (or wireguard-go) interface managed by `wg_netmanager`. Needs `CAP_NET_ADMIN`.
    Kernel,
    /// boringtun hub in this process. Needs nothing but a UDP socket.
    Userspace,
}

/// Address the userspace WireGuard socket binds to, for IPv4 and IPv6 peers alike.
const WG_BIND_ADDRESS: Ipv6Addr = Ipv6Addr::UNSPECIFIED;
/// Address the userspace WireGuard socket binds to if IPv6 is unavailable, e.g. in a container
/// without it.
const WG_FALLBACK_BIND_ADDRESS: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
/// Port 0 lets the OS pick a free port, like WireGuard without a `ListenPort`.
const RANDOM_PORT: u16 = 0;

/// `CAP_NET_ADMIN` from `linux/capability.h`.
const CAP_NET_ADMIN: u32 = 12;

pub static BACKEND: LazyLock<Backend> = LazyLock::new(|| {
    let backend = match env::var("WG_BACKEND").as_deref() {
        Ok("kernel") => Backend::Kernel,
        Ok("userspace") => Backend::Userspace,
        Ok(other) => panic!("WG_BACKEND must be \"kernel\" or \"userspace\", not {other:?}"),
        Err(_) if has_net_admin() => Backend::Kernel,
        Err(_) => Backend::Userspace,
    };
    info!("Using {backend:?} WireGuard backend");
    backend
});

/// Reads the effective capability set of this process.
fn has_net_admin() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|caps| u64::from_str_radix(caps.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_NET_ADMIN) != 0)
}

/// Sets the address of the interface `dev` named `wg_name` and brings it up. Unlike
/// `WireguardDevice::set_ip`, which only takes IPv4, `address` may be IPv6 as well.
pub fn set_ip(dev: &mut dyn WireguardDevice, wg_name: &str, address: IpNet) -> BoxResult<()> {
    match (address, *BACKEND) {
        (IpNet::V4(address), _) => dev.set_ip(&address.addr(), &address),
        (IpNet::V6(address), Backend::Kernel) => {
            let address = address.to_string();
            ip_command(&["-6", "address", "replace", &address, "dev", wg_name])?;
            ip_command(&["link", "set", wg_name, "up"])
        }
        (IpNet::V6(address), Backend::Userspace) => {
            UserspaceDevice::get(wg_name)
                .router()
                .lock()
                .unwrap()
                .set_address(Some(IpAddr::V6(address.addr())));
            Ok(())
        }
    }
}

/// Runs `ip` with `args`, like `wg_netmanager` does for IPv4.
fn ip_command(args: &[&str]) -> BoxResult<()> {
    let output = Command::new("ip").args(args).output()?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().into());
    }
    Ok(())
}

/// Binds a UDP socket for IPv4 and IPv6, or for IPv4 only if IPv6 is unavailable.
fn bind_udp(port: u16) -> std::io::Result<std::net::UdpSocket> {
    let dual_stack = || {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        // Independent of `net.ipv6.bindv6only`.
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::from((WG_BIND_ADDRESS, port)).into())?;
        Ok(socket.into())
    };
    dual_stack().or_else(|err: std::io::Error| {
        warn!("Cannot listen on IPv6: {err}, falling back to IPv4");
        std::net::UdpSocket::bind((WG_FALLBACK_BIND_ADDRESS, port))
    })
}

/// Drop-in replacement for `Arch::get_wg_dev` that returns the backend chosen by [`BACKEND`].
pub fn get_wg_dev(wg_name: &str) -> Box<dyn WireguardDevice> {
    match *BACKEND {
        Backend::Kernel => Arch::get_wg_dev(wg_name),
        Backend::Userspace => Box::new(UserspaceDevice::get(wg_name)),
    }
}

/// Handle to a userspace WireGuard interface. Like the kernel interface behind
/// `Arch::get_wg_dev`, the interface outlives the handle: every handle for the same name shares
/// the same router and socket.
#[derive(Clone)]
pub struct UserspaceDevice {
    inner: Arc<Inner>,
}

struct Inner {
    router: SharedRouter,
    io: Mutex<Option<Io>>,
}

/// The socket tasks of an interface that is up.
struct Io {
    /// The configured `ListenPort`, or `None` for a random one.
    listen_port: Option<u16>,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for Io {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

static DEVICES: LazyLock<Mutex<HashMap<String, UserspaceDevice>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

impl UserspaceDevice {
    pub fn get(wg_name: &str) -> Self {
        DEVICES
            .lock()
            .unwrap()
            .entry(wg_name.to_string())
            .or_insert_with(|| UserspaceDevice {
                inner: Arc::new(Inner {
                    // Until a configuration sets one, like an interface without a private key.
                    router: Arc::new(Mutex::new(Router::new(StaticSecret::random()))),
                    io: Mutex::new(None),
                }),
            })
            .clone()
    }

    pub fn router(&self) -> SharedRouter {
        Arc::clone(&self.inner.router)
    }

    /// Binds the UDP socket and starts the receive and timer tasks, unless they already run on
    /// the requested port. Must be called from within the tokio runtime.
    fn listen(&self, listen_port: Option<u16>) -> BoxResult<()> {
        let mut io = self.inner.io.lock().unwrap();
        if io
            .as_ref()
            .is_some_and(|io| listen_port.is_none() || io.listen_port == listen_port)
        {
            return Ok(());
        }
        // Stop the old tasks first so that the port is free again.
        *io = None;
        let socket = bind_udp(listen_port.unwrap_or(RANDOM_PORT))?;
        socket.set_nonblocking(true)?;
        let socket = Arc::new(UdpSocket::from_std(socket)?);
        debug!("Userspace WireGuard listening on {}", socket.local_addr()?);
        *io = Some(Io {
            listen_port,
            tasks: [
                tokio::spawn(receive(Arc::clone(&socket), self.router())),
                tokio::spawn(timers(socket, self.router())),
            ],
        });
        Ok(())
    }

    /// Applies a configuration like `wg setconf` (`replace`) or `wg syncconf`.
    fn update_conf(&self, conf: &str, replace: bool) -> BoxResult<()> {
        debug!("Update configuration: {conf}");
        let conf = ConfigurationFile::parse(conf)?;
        let peers = conf
            .peers()
            .iter()
            .map(peer_config)
            .collect::<BoxResult<Vec<_>>>()?;
        {
            let mut router = self.inner.router.lock().unwrap();
            router.set_private_key(StaticSecret::from(
                conf.interface().private_key().to_bytes(),
            ));
            if replace {
                router.remove_all_peers();
            } else {
                let keep: HashSet<_> = peers.iter().map(|p| p.public_key.to_bytes()).collect();
                for key in router.peer_keys() {
                    if !keep.contains(&key.to_bytes()) {
                        router.remove_peer(&key);
                    }
                }
            }
            for peer in peers {
                router.add_peer(peer);
            }
        }
        // `wg` brings the interface up only through `ip link set up`, but the userspace router
        // has no link state, so it serves as soon as it has a configuration.
        self.listen(*conf.interface().listen_port())
    }
}

/// Converts a `[Peer]` section into the router's peer configuration.
fn peer_config(peer: &wg_config_file::Peer) -> BoxResult<PeerConfig> {
    let endpoint = match peer.endpoint() {
        Some(endpoint) => Some(
            endpoint
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| format!("Endpoint {endpoint} does not resolve"))?,
        ),
        None => None,
    };
    Ok(PeerConfig {
        public_key: PublicKey::from(peer.public_key().to_bytes()),
        allowed_ips: peer
            .allowed_ips()
            .iter()
            .map(|net| AllowedIP {
                addr: net.addr(),
                cidr: net.prefix_len(),
            })
            .collect(),
        endpoint,
        preshared_key: *peer.preshared_key(),
        persistent_keepalive: *peer.persistent_keepalive(),
    })
}

impl WireguardDevice for UserspaceDevice {
    fn check_device(&self) -> BoxResult<bool> {
        Ok(self.inner.io.lock().unwrap().is_some())
    }

    fn create_device(&self) -> BoxResult<()> {
        self.listen(None)
    }

    fn take_down_device(&self) -> BoxResult<()> {
        *self.inner.io.lock().unwrap() = None;
        *self.inner.router.lock().unwrap() = Router::new(StaticSecret::random());
        Ok(())
    }

    fn set_ip(&mut self, ip: &Ipv4Addr, subnet: &Ipv4Net) -> BoxResult<()> {
        // Only checks the prefix length; the router only needs to know its own address.
        Ipv4Net::new(*ip, subnet.prefix_len())?;
        self.inner
            .router
            .lock()
            .unwrap()
            .set_address(Some(IpAddr::V4(*ip)));
        Ok(())
    }

    // Packets are routed by the peers' AllowedIPs only, so there is no routing table to change.

    fn add_route(&self, _host: Ipv4Addr, _gateway: Option<Ipv4Addr>) -> BoxResult<()> {
        Ok(())
    }

    fn replace_route(&self, _host: Ipv4Addr, _gateway: Option<Ipv4Addr>) -> BoxResult<()> {
        Ok(())
    }

    fn del_route(&self, _host: Ipv4Addr, _gateway: Option<Ipv4Addr>) -> BoxResult<()> {
        Ok(())
    }

    fn set_conf(&self, conf: &str) -> BoxResult<()> {
        self.update_conf(conf, true)
    }

    fn sync_conf(&self, conf: &str) -> BoxResult<()> {
        self.update_conf(conf, false)
    }

    fn flush_all(&self) -> BoxResult<()> {
        self.inner.router.lock().unwrap().set_address(None);
        Ok(())
    }

    fn retrieve_conf(&self) -> BoxResult<HashMap<String, SocketAddr>> {
        Ok(self.inner.router.lock().unwrap().peer_endpoints())
    }

    fn create_key_pair(&self) -> BoxResult<(String, String)> {
        let secret = StaticSecret::random();
        let public = PublicKey::from(&secret);
        Ok((
            BASE64_STANDARD.encode(secret.to_bytes()),
            BASE64_STANDARD.encode(public.as_bytes()),
        ))
    }
}

async fn send_all(socket: &UdpSocket, out: Outgoing) {
    // A dual-stack socket only sends to IPv4 peers by their IPv4-mapped IPv6 addresses.
    let dual_stack = socket.local_addr().is_ok_and(|a| a.is_ipv6());
    for (addr, packet) in out {
        let addr = match addr.ip() {
            IpAddr::V4(ip) if dual_stack => {
                SocketAddr::new(ip.to_ipv6_mapped().into(), addr.port())
            }
            _ => addr,
        };
        if let Err(err) = socket.send_to(&packet, addr).await {
            debug!("Unable to send to {addr}: {err}");
        }
    }
}

async fn receive(socket: Arc<UdpSocket>, router: SharedRouter) {
    let mut buf = vec![0; MAX_PACKET];
    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(r) => r,
            Err(err) => {
                error!("WireGuard socket: {err}");
                continue;
            }
        };
        // IPv4 peers arrive IPv4-mapped on a dual-stack socket, but are configured and shown
        // with their IPv4 addresses.
        let src = SocketAddr::new(src.ip().to_canonical(), src.port());
        let out = router.lock().unwrap().handle_datagram(src, &buf[..len]);
        send_all(&socket, out).await;
    }
}

async fn timers(socket: Arc<UdpSocket>, router: SharedRouter) {
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    loop {
        interval.tick().await;
        let out = router.lock().unwrap().tick();
        send_all(&socket, out).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wg_router::tests::{
        DEVICE_ENDPOINT, DEVICE_IP, HUB_IP, PLAYER_IP, STRANGER_IP, hub_net,
    };
    use wg_config_file::{ConfigurationFileBuilder, InterfaceBuilder, PeerBuilder};
    use x25519_dalek::{PublicKey as DalekPublicKey, StaticSecret as DalekSecret};

    fn peer(ip: Ipv4Addr, endpoint: Option<SocketAddr>) -> (String, wg_config_file::Peer) {
        let key = DalekPublicKey::from(&DalekSecret::random());
        let mut builder = PeerBuilder::default();
        builder
            .public_key(key)
            .allowed_ips(vec![Ipv4Net::from(ip).into()]);
        if let Some(endpoint) = endpoint {
            builder.endpoint_socket_addr(endpoint);
        }
        (
            BASE64_STANDARD.encode(key.as_bytes()),
            builder.build().unwrap(),
        )
    }

    fn conf(secret: &DalekSecret, peers: Vec<wg_config_file::Peer>) -> String {
        ConfigurationFileBuilder::default()
            .interface(
                InterfaceBuilder::default()
                    .private_key(secret.clone())
                    .build()
                    .unwrap(),
            )
            .peers(peers)
            .build()
            .unwrap()
            .format()
            .unwrap()
    }

    #[rocket::async_test]
    async fn applies_wg_configurations() {
        let mut dev = UserspaceDevice::get("test0");
        assert!(!dev.check_device().unwrap());
        dev.create_device().unwrap();
        assert!(dev.check_device().unwrap());
        dev.set_ip(&HUB_IP, &hub_net().trunc()).unwrap();

        let secret = DalekSecret::random();
        let (device_key, mut device) = peer(DEVICE_IP, Some(DEVICE_ENDPOINT));
        device = PeerBuilder::default()
            .public_key(*device.public_key())
            .allowed_ips(device.allowed_ips().clone())
            .endpoint(device.endpoint().clone().unwrap())
            .preshared_key_bytes(&[7; 32])
            .persistent_keepalive_seconds(25)
            .build()
            .unwrap();
        let (player_key, player) = peer(PLAYER_IP, None);
        dev.set_conf(&conf(&secret, vec![device.clone()])).unwrap();
        assert_eq!(
            dev.router().lock().unwrap().peer_keys().len(),
            1,
            "set_conf replaces the peers"
        );
        assert_eq!(
            dev.retrieve_conf().unwrap(),
            HashMap::from([(device_key.clone(), DEVICE_ENDPOINT)])
        );

        // Another handle sees the same interface, like a second `Arch::get_wg_dev`.
        let other = get_wg_dev_userspace("test0");
        other
            .sync_conf(&conf(&secret, vec![device, player]))
            .unwrap();
        assert_eq!(dev.router().lock().unwrap().peer_keys().len(), 2);

        let (_, stranger) = peer(STRANGER_IP, None);
        other.sync_conf(&conf(&secret, vec![stranger])).unwrap();
        let keys: Vec<_> = dev
            .router()
            .lock()
            .unwrap()
            .peer_keys()
            .iter()
            .map(|k| BASE64_STANDARD.encode(k.as_bytes()))
            .collect();
        assert_eq!(
            keys.len(),
            1,
            "sync_conf removes peers missing from the configuration"
        );
        assert!(!keys.contains(&device_key) && !keys.contains(&player_key));

        dev.take_down_device().unwrap();
        assert!(!other.check_device().unwrap());
    }

    fn get_wg_dev_userspace(name: &str) -> Box<dyn WireguardDevice> {
        Box::new(UserspaceDevice::get(name))
    }
}
