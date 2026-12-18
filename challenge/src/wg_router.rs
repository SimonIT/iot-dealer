//! Userspace WireGuard hub built on boringtun's `Tunn` state machine.
//!
//! The challenge container only relays traffic between its peers (IoT devices and players), so it
//! needs no tun device and no kernel WireGuard: every datagram arriving on the UDP socket is
//! decrypted with the sending peer's session, routed by destination address to the peer whose
//! AllowedIPs match, and re-encrypted with that peer's session. This works without `NET_ADMIN`.
//!
//! boringtun's own `Device` cannot be used for this, because it needs a tun interface and leaves
//! forwarding between peers to the kernel. Its building blocks are reused instead: the
//! `AllowedIps` routing table, the shared handshake `RateLimiter` and the `Tunn` sessions.

use boringtun::device::allowed_ips::AllowedIps;
use boringtun::device::peer::AllowedIP;
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::handshake::parse_handshake_anon;
use boringtun::noise::rate_limiter::RateLimiter;
use boringtun::noise::{Packet, Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Largest IP packet carried through the tunnel.
pub const MAX_PACKET: usize = 65_536;
/// Encrypted packets grow by a 16 byte header, up to 15 bytes of padding and a 16 byte tag.
const BUF_SIZE: usize = MAX_PACKET + 64;
/// Same limit boringtun's `Device` uses for handshakes per second before it answers with cookies.
const HANDSHAKE_RATE_LIMIT: u64 = 100;

pub type SharedRouter = Arc<Mutex<Router>>;
/// Datagrams to send on the UDP socket.
pub type Outgoing = Vec<(SocketAddr, Vec<u8>)>;

/// Ones' complement checksum used by IPv4 headers and ICMP/ICMPv6.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// If `packet` is an ICMP(v6) echo request, returns the corresponding echo reply.
fn echo_reply(packet: &[u8]) -> Option<Vec<u8>> {
    let version = packet.first()? >> 4;
    match version {
        4 => echo_reply_v4(packet),
        6 => echo_reply_v6(packet),
        _ => None,
    }
}

fn echo_reply_v4(packet: &[u8]) -> Option<Vec<u8>> {
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if packet.len() < ihl + 8 || packet[9] != 1 || packet[ihl] != 8 {
        return None;
    }
    let mut reply = packet.to_vec();
    let (left, right) = reply.split_at_mut(16);
    left[12..16].swap_with_slice(&mut right[..4]);
    reply[ihl] = 0;
    reply[ihl + 2] = 0;
    reply[ihl + 3] = 0;
    let cksum = internet_checksum(&reply[ihl..]);
    reply[ihl + 2..ihl + 4].copy_from_slice(&cksum.to_be_bytes());
    reply[10] = 0;
    reply[11] = 0;
    let cksum = internet_checksum(&reply[..ihl]);
    reply[10..12].copy_from_slice(&cksum.to_be_bytes());
    Some(reply)
}

fn echo_reply_v6(packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 48 || packet[6] != 58 || packet[40] != 128 {
        return None;
    }
    let mut reply = packet.to_vec();
    let (left, right) = reply.split_at_mut(24);
    left[8..24].swap_with_slice(&mut right[..16]);
    reply[40] = 129;
    reply[42] = 0;
    reply[43] = 0;
    // ICMPv6 checksum covers a pseudo-header (src, dst, length, next header = 58).
    let icmpv6 = &reply[40..];
    let mut sum: u32 = reply[8..40]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    sum += icmpv6.len() as u32 + 58;
    sum += icmpv6
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
        .sum::<u32>();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let cksum = !(sum as u16);
    reply[42..44].copy_from_slice(&cksum.to_be_bytes());
    Some(reply)
}

/// The `[Peer]` section of a WireGuard configuration.
#[derive(Clone)]
pub struct PeerConfig {
    pub public_key: PublicKey,
    pub allowed_ips: Vec<AllowedIP>,
    /// `None` keeps the endpoint the peer already has.
    pub endpoint: Option<SocketAddr>,
    pub preshared_key: Option<[u8; 32]>,
    pub persistent_keepalive: Option<u16>,
}

#[cfg(test)]
impl PeerConfig {
    pub fn new(public_key: PublicKey) -> Self {
        PeerConfig {
            public_key,
            allowed_ips: Vec::new(),
            endpoint: None,
            preshared_key: None,
            persistent_keepalive: None,
        }
    }
}

struct Peer {
    config: PeerConfig,
    tunn: Tunn,
}

pub struct Router {
    secret: StaticSecret,
    public: PublicKey,
    rate_limiter: Arc<RateLimiter>,
    last_rate_limiter_reset: Instant,
    /// A peer's position is its session index, so removed peers leave an empty slot behind
    /// instead of shifting the indices of the others.
    peers: Vec<Option<Peer>>,
    /// Longest-prefix match of the peers' AllowedIPs to their index in `peers`.
    peers_by_ip: AllowedIps<usize>,
    /// The hub's own tunnel address. It has no IP stack, so packets to it are dropped.
    address: Option<IpAddr>,
    buf: Vec<u8>,
}

impl Router {
    pub fn new(secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret);
        Router {
            rate_limiter: Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT)),
            last_rate_limiter_reset: Instant::now(),
            secret,
            public,
            peers: Vec::new(),
            peers_by_ip: AllowedIps::new(),
            address: None,
            buf: vec![0; BUF_SIZE],
        }
    }

    /// Replaces the private key. Like the kernel, this invalidates every session, so all peers
    /// handshake again.
    pub fn set_private_key(&mut self, secret: StaticSecret) {
        let public = PublicKey::from(&secret);
        if public == self.public {
            return;
        }
        self.rate_limiter = Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT));
        self.secret = secret;
        self.public = public;
        for index in 0..self.peers.len() {
            if let Some(peer) = &self.peers[index] {
                let tunn = self.new_tunn(&peer.config, index);
                self.peers[index].as_mut().unwrap().tunn = tunn;
            }
        }
    }

    pub fn set_address(&mut self, address: Option<IpAddr>) {
        self.address = address;
    }

    /// Adds a peer, or updates an existing one like `wg set`: AllowedIPs are replaced, the
    /// endpoint only if given, and the session is kept unless the preshared key or keepalive
    /// changed.
    pub fn add_peer(&mut self, mut config: PeerConfig) {
        let existing = self.peers.iter().position(|p| {
            p.as_ref()
                .is_some_and(|p| p.config.public_key == config.public_key)
        });
        let index = match existing {
            Some(index) => {
                let peer = self.peers[index].as_mut().unwrap();
                if config.endpoint.is_none() {
                    config.endpoint = peer.config.endpoint;
                }
                let keep_session = peer.config.preshared_key == config.preshared_key
                    && peer.config.persistent_keepalive == config.persistent_keepalive;
                if keep_session {
                    peer.config = config;
                } else {
                    let tunn = self.new_tunn(&config, index);
                    self.peers[index] = Some(Peer { config, tunn });
                }
                self.peers_by_ip.remove(&|i| *i == index);
                index
            }
            None => {
                let index = match self.peers.iter().position(Option::is_none) {
                    Some(free) => free,
                    None => {
                        self.peers.push(None);
                        self.peers.len() - 1
                    }
                };
                let tunn = self.new_tunn(&config, index);
                self.peers[index] = Some(Peer { config, tunn });
                index
            }
        };
        let peer = self.peers[index].as_ref().unwrap();
        for ip in &peer.config.allowed_ips {
            // Like the kernel, an AllowedIP moves to the peer that was configured last.
            self.peers_by_ip.insert(ip.addr, ip.cidr.into(), index);
        }
    }

    /// Removes a peer and drops its session. Returns whether it existed.
    pub fn remove_peer(&mut self, public_key: &PublicKey) -> bool {
        let Some(index) = self.peers.iter().position(|p| {
            p.as_ref()
                .is_some_and(|p| &p.config.public_key == public_key)
        }) else {
            return false;
        };
        self.peers[index] = None;
        self.peers_by_ip.remove(&|i| *i == index);
        true
    }

    pub fn remove_all_peers(&mut self) {
        self.peers.clear();
        self.peers_by_ip.clear();
    }

    pub fn peer_keys(&self) -> Vec<PublicKey> {
        self.peers
            .iter()
            .flatten()
            .map(|p| p.config.public_key)
            .collect()
    }

    /// Public key (base64) to endpoint of every peer with a known endpoint, like
    /// `WireguardDevice::retrieve_conf`.
    pub fn peer_endpoints(&self) -> HashMap<String, SocketAddr> {
        use base64::Engine;
        use base64::prelude::BASE64_STANDARD;
        self.peers
            .iter()
            .flatten()
            .filter_map(|p| {
                let key = BASE64_STANDARD.encode(p.config.public_key.as_bytes());
                Some((key, p.config.endpoint?))
            })
            .collect()
    }

    /// Processes one datagram received from `src`.
    pub fn handle_datagram(&mut self, src: SocketAddr, datagram: &[u8]) -> Outgoing {
        let mut out = Outgoing::new();

        // Check the MACs and the handshake rate limit before doing any Diffie-Hellman, then find
        // the peer: handshake initiations carry its static key, everything else our session index.
        let index = match self
            .rate_limiter
            .verify_packet(Some(src.ip()), datagram, &mut self.buf)
        {
            Ok(Packet::HandshakeInit(ref init)) => {
                match parse_handshake_anon(&self.secret, &self.public, init) {
                    Ok(half) => self.peers.iter().position(|p| {
                        p.as_ref().is_some_and(|p| {
                            p.config.public_key.as_bytes() == &half.peer_static_public
                        })
                    }),
                    Err(err) => {
                        debug!("Invalid handshake from {src}: {err:?}");
                        None
                    }
                }
            }
            Ok(Packet::HandshakeResponse(p)) => Some((p.receiver_idx >> 8) as usize),
            Ok(Packet::PacketCookieReply(p)) => Some((p.receiver_idx >> 8) as usize),
            Ok(Packet::PacketData(p)) => Some((p.receiver_idx >> 8) as usize),
            Err(TunnResult::WriteToNetwork(cookie)) => {
                out.push((src, cookie.to_vec()));
                None
            }
            Err(_) => None,
        };
        let Some((index, peer)) = index.and_then(|i| Some((i, self.peers.get_mut(i)?.as_mut()?)))
        else {
            return out;
        };

        // `decapsulate` runs the rate limiter's checks a second time, so handshakes count twice
        // towards the limit. boringtun's `Device` avoids that with `handle_verified_packet`, which
        // is not public.
        let mut forward = None;
        let mut input = datagram;
        loop {
            let (packet, source) = match peer.tunn.decapsulate(Some(src.ip()), input, &mut self.buf)
            {
                TunnResult::Done => break,
                TunnResult::Err(err) => {
                    debug!("Dropping packet from {src}: {err:?}");
                    break;
                }
                // Handshake responses and packets queued while waiting for a session. Repeat
                // with an empty datagram until the queue is drained.
                TunnResult::WriteToNetwork(packet) => {
                    peer.config.endpoint = Some(src);
                    out.push((src, packet.to_vec()));
                    input = &[];
                    continue;
                }
                TunnResult::WriteToTunnelV4(packet, source) => (packet, IpAddr::V4(source)),
                TunnResult::WriteToTunnelV6(packet, source) => (packet, IpAddr::V6(source)),
            };
            peer.config.endpoint = Some(src);
            // An empty packet is a keepalive. Anything else must come from an address that
            // routes back to the same peer, like the kernel's AllowedIPs check.
            if !packet.is_empty() && self.peers_by_ip.find(source) == Some(&index) {
                forward = Some(packet.to_vec());
            }
            break;
        }

        if let Some(packet) = forward {
            self.route(&packet, &mut out);
        }
        out
    }

    /// Encrypts a decrypted IP packet for the peer owning its destination address.
    /// ICMP echo requests addressed to the hub itself are answered with a reply.
    fn route(&mut self, packet: &[u8], out: &mut Outgoing) {
        let Some(dst) = Tunn::dst_address(packet) else {
            return;
        };
        if self.address == Some(dst) {
            if let Some(reply) = echo_reply(packet)
                && let Some(reply_dst) = Tunn::dst_address(&reply)
            {
                self.encapsulate_to(reply_dst, &reply, out);
            }
            return;
        }
        self.encapsulate_to(dst, packet, out);
    }

    fn encapsulate_to(&mut self, dst: IpAddr, packet: &[u8], out: &mut Outgoing) {
        let Some(peer) = self
            .peers_by_ip
            .find(dst)
            .and_then(|i| self.peers[*i].as_mut())
        else {
            debug!("No peer for {dst}");
            return;
        };
        match peer.tunn.encapsulate(packet, &mut self.buf) {
            TunnResult::WriteToNetwork(encrypted) => {
                if let Some(endpoint) = peer.config.endpoint {
                    out.push((endpoint, encrypted.to_vec()));
                }
            }
            TunnResult::Err(err) => debug!("Cannot encapsulate for {dst}: {err:?}"),
            _ => {}
        }
    }

    /// Drives handshake retries, rekeying and keepalives. Call every 100-250 ms.
    pub fn tick(&mut self) -> Outgoing {
        if self.last_rate_limiter_reset.elapsed() >= Duration::from_secs(1) {
            self.rate_limiter.reset_count();
            self.last_rate_limiter_reset = Instant::now();
        }
        let mut out = Outgoing::new();
        for peer in self.peers.iter_mut().flatten() {
            match peer.tunn.update_timers(&mut self.buf) {
                TunnResult::WriteToNetwork(packet) => {
                    if let Some(endpoint) = peer.config.endpoint {
                        out.push((endpoint, packet.to_vec()));
                    }
                }
                TunnResult::Err(WireGuardError::ConnectionExpired) | TunnResult::Done => {}
                TunnResult::Err(err) => debug!("Timer error: {err:?}"),
                _ => {}
            }
        }
        out
    }

    /// A session for `config`, sharing the hub's handshake rate limiter like boringtun's
    /// `Device` does.
    fn new_tunn(&self, config: &PeerConfig, index: usize) -> Tunn {
        // boringtun puts the 24 bit index into the upper bits of the session index and fills
        // the lower 8 bits itself; `handle_datagram` reverses that with `receiver_idx >> 8`.
        let index = u32::try_from(index)
            .ok()
            .filter(|i| *i < 1 << 24)
            .expect("too many peers");
        Tunn::new(
            self.secret.clone(),
            config.public_key,
            config.preshared_key,
            config.persistent_keepalive,
            index,
            Some(Arc::clone(&self.rate_limiter)),
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::DEFAULT_WG_PORT;
    use ipnet::Ipv4Net;
    use std::collections::VecDeque;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use types::IOT_DEVICE_WG_PORT;

    const WG_NETWORK_PREFIX_LEN: u8 = 24;

    // Tunnel addresses.
    pub(crate) const HUB_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 1);
    pub(crate) const DEVICE_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 2);
    pub(crate) const PLAYER_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 3);
    pub(crate) const STRANGER_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 9);
    const GATEWAY_IP: Ipv4Addr = Ipv4Addr::new(10, 42, 0, 254);
    // Tunnel addresses of an IPv6 tunnel, from the documentation range of RFC 3849.
    const HUB_IP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x42, 0, 0, 0, 0, 1);
    const DEVICE_IP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x42, 0, 0, 0, 0, 2);
    const PLAYER_IP6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x42, 0, 0, 0, 0, 3);

    // Public endpoints, from the documentation ranges of RFC 5737.
    const HUB: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), DEFAULT_WG_PORT);
    pub(crate) const DEVICE_ENDPOINT: SocketAddr = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
        IOT_DEVICE_WG_PORT,
    );
    const PLAYER_ENDPOINT: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 40000);
    const GATEWAY_ENDPOINT: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50)), IOT_DEVICE_WG_PORT);
    const STRANGER_ENDPOINT: SocketAddr =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99)), 1);

    /// The tunnel network, with the hub's address.
    pub(crate) fn hub_net() -> Ipv4Net {
        Ipv4Net::new(HUB_IP, WG_NETWORK_PREFIX_LEN).unwrap()
    }

    /// Minimal IPv6/UDP-style packet; only the header fields boringtun looks at are set.
    fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 40];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        packet.extend_from_slice(payload);
        packet
    }

    /// Minimal IPv4/UDP-style packet; only the header fields boringtun looks at are set.
    fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        packet.extend_from_slice(payload);
        packet
    }

    /// Minimal IP packet of the version of `src` and `dst`.
    fn packet(src: IpAddr, dst: IpAddr, payload: &[u8]) -> Vec<u8> {
        match (src, dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => ipv4(src, dst, payload),
            (IpAddr::V6(src), IpAddr::V6(dst)) => ipv6(src, dst, payload),
            _ => panic!("{src} and {dst} are of different IP versions"),
        }
    }

    struct Client {
        addr: SocketAddr,
        ip: IpAddr,
        secret: StaticSecret,
        tunn: Tunn,
        received: Vec<Vec<u8>>,
    }

    impl Client {
        fn new(addr: SocketAddr, ip: impl Into<IpAddr>, hub: PublicKey) -> Self {
            let secret = StaticSecret::random();
            let tunn = Tunn::new(secret.clone(), hub, None, None, 1, None);
            Client {
                addr,
                ip: ip.into(),
                secret,
                tunn,
                received: Vec::new(),
            }
        }

        fn public(&self) -> PublicKey {
            PublicKey::from(&self.secret)
        }
    }

    /// Delivers datagrams between the hub and the clients until nothing is in flight.
    fn run(
        router: &mut Router,
        clients: &mut [Client],
        mut wire: VecDeque<(SocketAddr, SocketAddr, Vec<u8>)>,
    ) {
        let mut buf = vec![0; BUF_SIZE];
        let mut steps = 0;
        while let Some((from, to, data)) = wire.pop_front() {
            steps += 1;
            assert!(steps < 100, "packets keep bouncing");
            if to == HUB {
                for (dst, packet) in router.handle_datagram(from, &data) {
                    wire.push_back((HUB, dst, packet));
                }
                continue;
            }
            let client = clients
                .iter_mut()
                .find(|c| c.addr == to)
                .expect("unknown address");
            let mut input = data.as_slice();
            loop {
                match client.tunn.decapsulate(Some(from.ip()), input, &mut buf) {
                    TunnResult::WriteToNetwork(p) => {
                        wire.push_back((client.addr, HUB, p.to_vec()));
                        input = &[];
                    }
                    TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
                        if !p.is_empty() {
                            client.received.push(p.to_vec());
                        }
                        break;
                    }
                    _ => break,
                }
            }
        }
    }

    fn send(client: &mut Client, packet: &[u8]) -> VecDeque<(SocketAddr, SocketAddr, Vec<u8>)> {
        let mut buf = vec![0; BUF_SIZE];
        match client.tunn.encapsulate(packet, &mut buf) {
            TunnResult::WriteToNetwork(p) => VecDeque::from([(client.addr, HUB, p.to_vec())]),
            other => panic!("unexpected {other:?}"),
        }
    }

    fn peer_config(client: &Client, endpoint: Option<SocketAddr>) -> PeerConfig {
        PeerConfig {
            allowed_ips: vec![AllowedIP {
                addr: client.ip,
                cidr: if client.ip.is_ipv4() { 32 } else { 128 },
            }],
            endpoint,
            ..PeerConfig::new(client.public())
        }
    }

    fn setup() -> (Router, Vec<Client>) {
        setup_tunnel(HUB_IP.into(), PLAYER_IP.into(), DEVICE_IP.into())
    }

    fn setup_tunnel(hub_ip: IpAddr, player_ip: IpAddr, device_ip: IpAddr) -> (Router, Vec<Client>) {
        let mut router = Router::new(StaticSecret::random());
        router.set_address(Some(hub_ip));
        let hub = router.public;
        // A player (endpoint learned on first handshake) and an IoT device (configured endpoint).
        let player = Client::new(PLAYER_ENDPOINT, player_ip, hub);
        let device = Client::new(DEVICE_ENDPOINT, device_ip, hub);
        router.add_peer(peer_config(&player, None));
        router.add_peer(peer_config(&device, Some(device.addr)));
        (router, vec![player, device])
    }

    #[test]
    fn routes_between_peers_in_both_directions() {
        let (mut router, mut clients) = setup();
        let (player_ip, device_ip) = (clients[0].ip, clients[1].ip);

        // The hub has to handshake with both peers before the packet arrives.
        let request = packet(player_ip, device_ip, b"GET /flag");
        let wire = send(&mut clients[0], &request);
        run(&mut router, &mut clients, wire);
        assert_eq!(clients[1].received, vec![request]);

        let reply = packet(device_ip, player_ip, b"flag{...}");
        let wire = send(&mut clients[1], &reply);
        run(&mut router, &mut clients, wire);
        assert_eq!(clients[0].received, vec![reply]);
    }

    #[test]
    fn routes_in_ipv6_tunnel() {
        let (mut router, mut clients) =
            setup_tunnel(HUB_IP6.into(), PLAYER_IP6.into(), DEVICE_IP6.into());
        let (player_ip, device_ip) = (clients[0].ip, clients[1].ip);

        let request = packet(player_ip, device_ip, b"GET /flag");
        let wire = send(&mut clients[0], &request);
        run(&mut router, &mut clients, wire);
        assert_eq!(clients[1].received, vec![request]);

        let reply = packet(device_ip, player_ip, b"flag{...}");
        let wire = send(&mut clients[1], &reply);
        run(&mut router, &mut clients, wire);
        assert_eq!(clients[0].received, vec![reply]);

        // Neither a spoofed source nor the hub's own address is forwarded.
        let spoofed = packet(device_ip, device_ip, b"spoofed");
        let wire = send(&mut clients[0], &spoofed);
        run(&mut router, &mut clients, wire);
        let to_hub = packet(player_ip, HUB_IP6.into(), b"ping");
        let wire = send(&mut clients[0], &to_hub);
        run(&mut router, &mut clients, wire);
        assert_eq!(clients[1].received.len(), 1);
    }

    #[test]
    fn drops_spoofed_source_and_packets_to_hub() {
        let (mut router, mut clients) = setup();
        let device_ip = clients[1].ip;

        // Pretending to be the device itself is not allowed by the player's AllowedIP.
        let spoofed = packet(device_ip, device_ip, b"spoofed");
        let wire = send(&mut clients[0], &spoofed);
        run(&mut router, &mut clients, wire);

        let to_hub = packet(clients[0].ip, HUB_IP.into(), b"ping");
        let wire = send(&mut clients[0], &to_hub);
        run(&mut router, &mut clients, wire);

        assert!(clients[1].received.is_empty());
    }

    #[test]
    fn routes_by_longest_prefix() {
        let (mut router, mut clients) = setup();
        // A gateway for the whole subnet in the first slot, so that a first-match lookup would
        // pick it over the /32 peers it overlaps with.
        router.remove_peer(&clients[0].public());
        let gateway = Client::new(GATEWAY_ENDPOINT, GATEWAY_IP, router.public);
        router.add_peer(PeerConfig {
            allowed_ips: vec![AllowedIP {
                addr: hub_net().network().into(),
                cidr: WG_NETWORK_PREFIX_LEN,
            }],
            endpoint: Some(gateway.addr),
            ..PeerConfig::new(gateway.public())
        });
        clients.push(gateway);
        router.add_peer(peer_config(&clients[0], None));
        let (player_ip, device_ip) = (clients[0].ip, clients[1].ip);

        let to_device = packet(player_ip, device_ip, b"device");
        let wire = send(&mut clients[0], &to_device);
        run(&mut router, &mut clients, wire);
        let elsewhere = packet(player_ip, STRANGER_IP.into(), b"gateway");
        let wire = send(&mut clients[0], &elsewhere);
        run(&mut router, &mut clients, wire);

        assert_eq!(clients[1].received, vec![to_device]);
        assert_eq!(clients[2].received, vec![elsewhere]);
    }

    #[test]
    fn ignores_unknown_peers() {
        let (mut router, mut clients) = setup();
        let stranger = Client::new(STRANGER_ENDPOINT, STRANGER_IP, router.public);
        clients.push(stranger);
        let packet = packet(STRANGER_IP.into(), clients[1].ip, b"hi");
        let wire = send(&mut clients[2], &packet);
        run(&mut router, &mut clients, wire);
        assert!(clients[1].received.is_empty());
        assert!(clients[2].received.is_empty());
    }

    fn icmp_echo_request_v4(src: Ipv4Addr, dst: Ipv4Addr, id: u16, seq: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = 1; // ICMP
        packet[12..16].copy_from_slice(&src.octets());
        packet[16..20].copy_from_slice(&dst.octets());
        let cksum = super::internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&cksum.to_be_bytes());
        packet[20] = 8; // echo request
        packet[24..26].copy_from_slice(&id.to_be_bytes());
        packet[26..28].copy_from_slice(&seq.to_be_bytes());
        let cksum = super::internet_checksum(&packet[20..]);
        packet[22..24].copy_from_slice(&cksum.to_be_bytes());
        packet
    }

    fn icmpv6_echo_request(src: Ipv6Addr, dst: Ipv6Addr, id: u16, seq: u16) -> Vec<u8> {
        let mut packet = vec![0u8; 40 + 8];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&8u16.to_be_bytes());
        packet[6] = 58; // ICMPv6
        packet[7] = 64;
        packet[8..24].copy_from_slice(&src.octets());
        packet[24..40].copy_from_slice(&dst.octets());
        packet[40] = 128; // type: echo request
        packet[44..46].copy_from_slice(&id.to_be_bytes());
        packet[46..48].copy_from_slice(&seq.to_be_bytes());
        // ICMPv6 checksum with pseudo-header
        let mut sum: u32 = packet[8..40]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum();
        sum += 8u32 + 58; // length + next header
        sum += packet[40..48]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
            .sum::<u32>();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let cksum = !(sum as u16);
        packet[42..44].copy_from_slice(&cksum.to_be_bytes());
        packet
    }

    #[test]
    fn replies_to_icmp_echo_request() {
        let (mut router, mut clients) = setup();
        let ping = icmp_echo_request_v4(PLAYER_IP, HUB_IP, 0x1234, 1);
        let wire = send(&mut clients[0], &ping);
        run(&mut router, &mut clients, wire);
        assert_eq!(clients[0].received.len(), 1);
        let reply = &clients[0].received[0];
        assert_eq!(reply[0] >> 4, 4);
        assert_eq!(reply[9], 1); // ICMP
        assert_eq!(reply[12..16], HUB_IP.octets()); // src = hub
        assert_eq!(reply[16..20], PLAYER_IP.octets()); // dst = player
        assert_eq!(reply[20], 0); // type = echo reply
    }

    #[test]
    fn replies_to_icmpv6_echo_request() {
        let (mut router, mut clients) =
            setup_tunnel(HUB_IP6.into(), PLAYER_IP6.into(), DEVICE_IP6.into());
        let ping = icmpv6_echo_request(PLAYER_IP6, HUB_IP6, 0x5678, 1);
        let wire = send(&mut clients[0], &ping);
        run(&mut router, &mut clients, wire);
        assert_eq!(clients[0].received.len(), 1);
        let reply = &clients[0].received[0];
        assert_eq!(reply[0] >> 4, 6);
        assert_eq!(reply[6], 58); // ICMPv6
        assert_eq!(&reply[8..24], &HUB_IP6.octets()); // src = hub
        assert_eq!(&reply[24..40], &PLAYER_IP6.octets()); // dst = player
        assert_eq!(reply[40], 129); // type = echo reply
    }
}
