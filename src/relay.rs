//! Relays the WireGuard traffic of the IoT devices and the players to the challenge containers.
//!
//! The IoT devices and the players cannot reach the challenge containers, and the reverse, so
//! all of them send their WireGuard datagrams to the dealer instead, all to the one UDP port
//! [`RELAY_PORT`]. The relay forwards them without decrypting anything, telling the peers apart
//! by the plaintext parts of the WireGuard messages:
//!
//! - Handshakes carry a `mac1`, keyed with the public key of their receiver. A handshake whose
//!   `mac1` matches a device's or player's key comes from its container, one whose `mac1`
//!   matches a container's key from one of the container's peers.
//! - Cookie replies and transport data carry the receiver's session index, which the receiver
//!   chose in its handshake message. The relay remembers the indices the peers choose, so it
//!   knows which peer the container's datagrams are for.
//!
//! An IoT device is known by its address. A player's address is learned when its container
//! answers the player's handshake, since the answer's `mac1` names the player. Whatever comes
//! from a known peer goes to its container.
//!
//! The containers' addresses are not known up front, e.g. they may be behind NAT, so they are
//! learned from the handshakes they send to their peers. The containers keep the paths open with
//! a persistent keepalive.
//!
//! Anybody knowing a container's public key, like its players, can make up handshakes to it, so
//! a session index is never handed to another peer while it is in use, and the index of a device
//! is only learned from the device's address. A player can make up handshakes to itself, so these
//! only move the container of that player, and the address new players reach the container at
//! only if the container has no IoT devices.

use blake2::digest::consts::U16;
use blake2::digest::{FixedOutput, KeyInit, Update};
use blake2::{Blake2s256, Blake2sMac, Digest};
use std::collections::HashMap;
use std::env;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

/// UDP port of the relay, [`DEFAULT_RELAY_PORT`] unless overridden by `RELAY_PORT`.
pub(crate) static RELAY_PORT: LazyLock<u16> = LazyLock::new(|| {
    env::var("RELAY_PORT").map_or(DEFAULT_RELAY_PORT, |port| {
        port.trim()
            .parse()
            .expect("RELAY_PORT must be a port number")
    })
});
const DEFAULT_RELAY_PORT: u16 = 51821;

/// Address of the relay the IoT devices use as their WireGuard endpoint, if set by `RELAY_HOST`.
/// Otherwise, the dealer's address on the route to the device is used.
static RELAY_HOST: LazyLock<Option<IpAddr>> = LazyLock::new(|| {
    env::var("RELAY_HOST")
        .ok()
        .map(|host| host.parse().expect("RELAY_HOST must be an IP address"))
});

/// Host the players reach the relay at, if set by `RELAY_PUBLIC_HOST`. Otherwise, the
/// containers hand out the dealer's address they know, their `DISTRIBUTION_HOST`.
pub(crate) static RELAY_PUBLIC_HOST: LazyLock<Option<String>> =
    LazyLock::new(|| env::var("RELAY_PUBLIC_HOST").ok());

/// Largest datagram relayed. WireGuard keeps its datagrams below the path MTU, so this is plenty.
const MAX_DATAGRAM: usize = 65535;

/// A WireGuard public key, or a key derived from one.
type Key = [u8; 32];

/// WireGuard message types, the first byte of a message followed by three zero bytes.
const HANDSHAKE_INIT: u8 = 1;
const HANDSHAKE_RESP: u8 = 2;
const COOKIE_REPLY: u8 = 3;
const TRANSPORT_DATA: u8 = 4;
/// Sizes of the messages and the offset of the handshakes' `mac1`.
const HANDSHAKE_INIT_LEN: usize = 148;
const HANDSHAKE_INIT_MAC1: usize = 116;
const HANDSHAKE_RESP_LEN: usize = 92;
const HANDSHAKE_RESP_MAC1: usize = 60;
const COOKIE_REPLY_LEN: usize = 64;
/// An empty transport message, a keepalive, is the shortest one.
const TRANSPORT_DATA_MIN_LEN: usize = 32;
const LABEL_MAC1: &[u8] = b"mac1----";

/// How long a session index is remembered after the handshake that chose it. WireGuard rejects a
/// session after 180 s (`REJECT_AFTER_TIME`), and renews it well before.
const INDEX_LIFETIME: Duration = Duration::from_secs(240);
/// How often forgotten indices and unanswered players are swept away.
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// The relay.
pub(crate) static RELAYS: LazyLock<Relays> = LazyLock::new(Relays::default);

/// The peer of a container that is relayed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum RelayId {
    /// An IoT device, by id.
    Device(i32),
    /// A player, by id.
    Player(i32),
}

impl std::fmt::Display for RelayId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RelayId::Device(id) => write!(f, "IoT device {id}"),
            RelayId::Player(id) => write!(f, "player {id}"),
        }
    }
}

/// The two sides of a relayed peer.
pub(crate) struct Endpoints<'a> {
    /// The peer's WireGuard public key.
    pub peer_key: &'a [u8],
    /// The peer's address if it is known up front, like an IoT device's. Otherwise it is learned
    /// from the container's answer to the peer's handshake.
    pub peer: Option<SocketAddr>,
    /// The container's WireGuard public key.
    pub container_key: &'a [u8],
    /// Where the peer's datagrams go until the container sent a handshake itself.
    pub container: Option<SocketAddr>,
}

#[derive(Default)]
pub(crate) struct Relays {
    router: Arc<Mutex<Router>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Relays {
    /// Starts relaying between a peer and its container, and returns the relay's port. A peer
    /// that is relayed already is replaced.
    pub(crate) fn start(&self, id: RelayId, endpoints: Endpoints) -> io::Result<u16> {
        let peer_key = key(endpoints.peer_key)?;
        let container_key = key(endpoints.container_key)?;
        self.ensure_running()?;
        self.router.lock().unwrap().add(
            id,
            &peer_key,
            endpoints.peer,
            &container_key,
            endpoints.container,
        );
        info!("Relaying WireGuard of {id} on port {}", *RELAY_PORT);
        Ok(*RELAY_PORT)
    }

    /// Whether the WireGuard of a peer is relayed.
    pub(crate) fn is_relayed(&self, id: RelayId) -> bool {
        self.router.lock().unwrap().peers.contains_key(&id)
    }

    /// When a relayed peer last sent a WireGuard message, `None` if it isn't relayed or didn't
    /// send any yet. The IoT devices send a keepalive at least every 25 s.
    pub(crate) fn last_seen(&self, id: RelayId) -> Option<Instant> {
        self.router.lock().unwrap().peers.get(&id)?.last_seen
    }

    /// Stops relaying the WireGuard of a peer.
    pub(crate) fn stop(&self, id: RelayId) {
        if self.router.lock().unwrap().remove(id) {
            info!("Stopped relaying WireGuard of {id}");
        }
    }

    /// Binds the relay's socket and starts relaying on it, unless that happened already.
    fn ensure_running(&self) -> io::Result<()> {
        let mut task = self.task.lock().unwrap();
        if task.as_ref().is_some_and(|task| !task.is_finished()) {
            return Ok(());
        }
        let socket = UdpSocket::from_std(bind(*RELAY_PORT)?)?;
        *task = Some(tokio::spawn(relay(socket, self.router.clone())));
        Ok(())
    }
}

/// A WireGuard public key, or an error if `bytes` isn't one.
fn key(bytes: &[u8]) -> io::Result<Key> {
    bytes.try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "A WireGuard public key has 32 bytes",
        )
    })
}

/// The relay's address as the IoT device at `device_ip` reaches it.
pub(crate) fn relay_host(device_ip: IpAddr) -> io::Result<IpAddr> {
    if let Some(host) = *RELAY_HOST {
        return Ok(host);
    }
    // Connecting a UDP socket sends nothing, but picks the source address of the route.
    let unspecified: IpAddr = match device_ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = StdUdpSocket::bind((unspecified, 0))?;
    socket.connect((device_ip, types::COAP_PORT))?;
    Ok(socket.local_addr()?.ip())
}

/// Binds a non-blocking UDP socket for IPv4 and IPv6, or for IPv4 only if IPv6 is unavailable.
fn bind(port: u16) -> io::Result<StdUdpSocket> {
    let socket = StdUdpSocket::bind((Ipv6Addr::UNSPECIFIED, port)).or_else(|e| {
        if e.kind() == io::ErrorKind::AddrInUse {
            return Err(e);
        }
        StdUdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))
    })?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// `addr` in the address family of a socket bound to `local`. A dual-stack IPv6 socket reaches
/// IPv4 addresses as IPv4-mapped IPv6 addresses.
fn for_socket(addr: SocketAddr, local: SocketAddr) -> SocketAddr {
    match (addr.ip(), local) {
        (IpAddr::V4(ip), SocketAddr::V6(_)) => {
            SocketAddr::new(ip.to_ipv6_mapped().into(), addr.port())
        }
        _ => addr,
    }
}

fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// `HASH("mac1----" || public_key)`, the key of the `mac1` of handshakes sent to that peer.
fn mac1_key(public_key: &[u8]) -> Key {
    let mut hash = Blake2s256::new();
    Digest::update(&mut hash, LABEL_MAC1);
    Digest::update(&mut hash, public_key);
    hash.finalize().into()
}

/// A WireGuard message, as far as the relay looks into it.
#[derive(Debug, PartialEq)]
enum Message<'a> {
    /// A handshake initiation or response, with the index its sender chose, the index of the
    /// receiver if it is a response, and the bytes its `mac1` is computed over and the `mac1`.
    Handshake {
        sender: u32,
        receiver: Option<u32>,
        macced: &'a [u8],
        mac1: &'a [u8],
    },
    /// A cookie reply or transport data, for the session with the receiver's index.
    ToIndex(u32),
}

fn index_at(datagram: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(datagram[offset..offset + 4].try_into().unwrap())
}

fn parse(datagram: &[u8]) -> Option<Message<'_>> {
    if datagram.len() < 4 || datagram[1..4] != [0, 0, 0] {
        return None;
    }
    let handshake = |mac1_offset: usize, receiver: Option<u32>| Message::Handshake {
        sender: index_at(datagram, 4),
        receiver,
        macced: &datagram[..mac1_offset],
        mac1: &datagram[mac1_offset..mac1_offset + 16],
    };
    match (datagram[0], datagram.len()) {
        (HANDSHAKE_INIT, HANDSHAKE_INIT_LEN) => Some(handshake(HANDSHAKE_INIT_MAC1, None)),
        (HANDSHAKE_RESP, HANDSHAKE_RESP_LEN) => {
            Some(handshake(HANDSHAKE_RESP_MAC1, Some(index_at(datagram, 8))))
        }
        (COOKIE_REPLY, COOKIE_REPLY_LEN) => Some(Message::ToIndex(index_at(datagram, 4))),
        (TRANSPORT_DATA, len) if len >= TRANSPORT_DATA_MIN_LEN => {
            Some(Message::ToIndex(index_at(datagram, 4)))
        }
        _ => None,
    }
}

/// `MAC(mac1_key, macced)`, the `mac1` of a handshake.
fn mac1(macced: &[u8], mac1_key: &Key) -> [u8; 16] {
    let mut mac = Blake2sMac::<U16>::new_from_slice(mac1_key).unwrap();
    Update::update(&mut mac, macced);
    mac.finalize_fixed().into()
}

/// Whether a handshake's `mac1` is keyed with `mac1_key`, i.e. the handshake is for the peer
/// with the public key `mac1_key` was derived from.
fn mac1_matches(macced: &[u8], mac1_bytes: &[u8], mac1_key: &Key) -> bool {
    // The relay only uses this to pick a destination, so a constant-time comparison isn't needed.
    mac1_bytes == mac1(macced, mac1_key)
}

/// A relayed IoT device or player.
struct Peer {
    container_key: Key,
    /// `mac1` key of handshakes to the peer, which only its container sends.
    mac1_key: Key,
    /// The IP address the peer is known to send from, an IoT device's. A player has none.
    fixed_ip: Option<IpAddr>,
    /// The peer's address, `None` until it is known. Updated to wherever it sends from.
    addr: Option<SocketAddr>,
    /// The container's address as learned from its handshakes to this peer.
    container: Option<SocketAddr>,
    /// When the peer last sent a WireGuard message, `None` if it didn't yet.
    last_seen: Option<Instant>,
}

/// A container with relayed peers.
struct Container {
    /// `mac1` key of handshakes to the container, which its peers send.
    mac1_key: Key,
    /// The address the container was last seen at, for peers that haven't heard of it yet.
    addr: Option<SocketAddr>,
    /// Whether `addr` was learned from a handshake to an IoT device. A player can make up
    /// handshakes to itself, so these are trusted less.
    addr_from_device: bool,
    /// Number of relayed peers.
    peers: usize,
}

/// Where the datagrams to a session index go.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Target {
    Peer(RelayId),
    /// A player that sent a handshake from this address, whose answer hasn't named it yet.
    Unbound(SocketAddr),
}

struct Index {
    container_key: Key,
    target: Target,
    /// The container address the handshake that chose the index was sent to, for an unbound
    /// target.
    via: Option<SocketAddr>,
    expires: Instant,
}

/// Decides where each datagram goes.
#[derive(Default)]
struct Router {
    peers: HashMap<RelayId, Peer>,
    containers: HashMap<Key, Container>,
    /// The known addresses of the peers.
    by_addr: HashMap<SocketAddr, RelayId>,
    /// The IoT devices' IP addresses.
    by_ip: HashMap<IpAddr, RelayId>,
    /// Players that sent a handshake to a container, but aren't named by an answer yet.
    unbound: HashMap<SocketAddr, (Key, Instant)>,
    /// The session indices the peers chose. There may be several peers with the same index, as
    /// long as they are peers of different containers.
    indices: HashMap<u32, Vec<Index>>,
    last_sweep: Option<Instant>,
}

impl Router {
    fn add(
        &mut self,
        id: RelayId,
        peer_key: &Key,
        peer: Option<SocketAddr>,
        container_key: &Key,
        container: Option<SocketAddr>,
    ) {
        self.remove(id);
        let peer = peer.map(canonical);
        let container = container.map(canonical);
        let fixed_ip = peer.map(|p| p.ip());
        if let Some(ip) = fixed_ip {
            self.by_ip.insert(ip, id);
        }
        let entry = self
            .containers
            .entry(*container_key)
            .or_insert_with(|| Container {
                mac1_key: mac1_key(container_key),
                addr: None,
                addr_from_device: false,
                peers: 0,
            });
        entry.peers += 1;
        if entry.addr.is_none() {
            entry.addr = container;
        }
        self.peers.insert(
            id,
            Peer {
                container_key: *container_key,
                mac1_key: mac1_key(peer_key),
                fixed_ip,
                addr: None,
                container,
                last_seen: None,
            },
        );
        if let Some(addr) = peer {
            self.set_peer_addr(id, addr);
        }
    }

    /// Forgets a peer, and returns whether it was known.
    fn remove(&mut self, id: RelayId) -> bool {
        let Some(peer) = self.peers.remove(&id) else {
            return false;
        };
        if let Some(addr) = peer.addr {
            self.by_addr.remove(&addr);
        }
        if let Some(ip) = peer.fixed_ip {
            self.by_ip.remove(&ip);
        }
        if let Some(container) = self.containers.get_mut(&peer.container_key) {
            container.peers -= 1;
            if container.peers == 0 {
                self.containers.remove(&peer.container_key);
            }
        }
        self.retain_indices(|index| index.target != Target::Peer(id));
        true
    }

    /// Where a datagram from `src` goes, if anywhere.
    fn route(&mut self, src: SocketAddr, datagram: &[u8], now: Instant) -> Option<SocketAddr> {
        self.sweep(now);
        let message = parse(datagram)?;

        if let Some(id) = self.known_peer(src) {
            if let Some(peer) = self.peers.get_mut(&id) {
                peer.last_seen = Some(now);
            }
            return self.route_from_peer(id, src, &message, now);
        }
        match message {
            Message::Handshake {
                sender,
                receiver,
                macced,
                mac1,
            } => {
                if let Some(id) = self.peer_with_mac1(src, macced, mac1) {
                    return self.handshake_from_container(id, src, receiver);
                }
                self.handshake_from_unbound(src, sender, macced, mac1, now)
            }
            Message::ToIndex(index) => self.to_index(src, index, now).or_else(|| {
                // E.g. a player's transport data before the container's answer named it.
                let (container_key, _) = self.unbound.get(&src)?;
                self.containers.get(container_key)?.addr
            }),
        }
    }

    /// The peer `src` belongs to, if it's a known one. An IoT device may be behind NAT, so its
    /// port can change.
    fn known_peer(&mut self, src: SocketAddr) -> Option<RelayId> {
        if let Some(&id) = self.by_addr.get(&src) {
            return Some(id);
        }
        let id = *self.by_ip.get(&src.ip())?;
        self.set_peer_addr(id, src);
        Some(id)
    }

    fn set_peer_addr(&mut self, id: RelayId, addr: SocketAddr) {
        let Some(peer) = self.peers.get_mut(&id) else {
            return;
        };
        if let Some(old) = peer.addr.replace(addr) {
            self.by_addr.remove(&old);
        }
        // Another player's stale address, which moved here, is not theirs anymore.
        if let Some(previous) = self.by_addr.insert(addr, id)
            && previous != id
            && let Some(peer) = self.peers.get_mut(&previous)
        {
            peer.addr = None;
        }
    }

    /// A datagram from a known peer, which goes to its container.
    fn route_from_peer(
        &mut self,
        id: RelayId,
        src: SocketAddr,
        message: &Message,
        now: Instant,
    ) -> Option<SocketAddr> {
        let peer = self.peers.get(&id)?;
        let container_key = peer.container_key;
        let container = self.containers.get(&container_key)?;
        let dst = peer.container.or(container.addr);
        if let Message::Handshake {
            sender,
            macced,
            mac1,
            ..
        } = *message
        {
            // Only handshakes to the container, the others are made up.
            if !mac1_matches(macced, mac1, &container.mac1_key) {
                return None;
            }
            if !self.claim(sender, container_key, Target::Peer(id), None, now) {
                warn!(
                    "Session index {sender:#x} of {id} is taken, dropping its handshake from {src}"
                );
                return None;
            }
        }
        dst
    }

    /// The peer a handshake from a container to `src` is for, by its `mac1`. Peers with the same
    /// key, e.g. a player of several containers, are told apart by the container's address.
    fn peer_with_mac1(&self, src: SocketAddr, macced: &[u8], mac1: &[u8]) -> Option<RelayId> {
        let mut found = None;
        for (&id, peer) in &self.peers {
            if mac1_matches(macced, mac1, &peer.mac1_key) {
                if peer.container == Some(src) {
                    return Some(id);
                }
                found.get_or_insert(id);
            }
        }
        found
    }

    /// A handshake from a container to the peer `id`, which also tells where the container is.
    /// An answer to an unbound player's handshake tells which player it was.
    fn handshake_from_container(
        &mut self,
        id: RelayId,
        src: SocketAddr,
        receiver: Option<u32>,
    ) -> Option<SocketAddr> {
        let peer = self.peers.get_mut(&id)?;
        if peer.container != Some(src) {
            info!("Container of {id} is at {src}");
            peer.container = Some(src);
        }
        let container_key = peer.container_key;
        let from_device = matches!(id, RelayId::Device(_));
        if let Some(container) = self.containers.get_mut(&container_key)
            && (from_device || !container.addr_from_device)
        {
            container.addr = Some(src);
            container.addr_from_device = from_device;
        }

        if let (RelayId::Player(_), Some(receiver)) = (id, receiver)
            && let Some(index) = self.indices.get_mut(&receiver).and_then(|indices| {
                indices.iter_mut().find(|index| {
                    index.container_key == container_key
                        && matches!(index.target, Target::Unbound(_))
                })
            })
            && let Target::Unbound(addr) = index.target
        {
            index.target = Target::Peer(id);
            index.via = None;
            self.unbound.remove(&addr);
            info!("{id} is at {addr}");
            self.set_peer_addr(id, addr);
        }
        self.peers.get(&id)?.addr
    }

    /// A handshake from an unknown address, which goes to the container it is for, if any. It is
    /// a player's, which the container's answer will name.
    fn handshake_from_unbound(
        &mut self,
        src: SocketAddr,
        sender: u32,
        macced: &[u8],
        mac1: &[u8],
        now: Instant,
    ) -> Option<SocketAddr> {
        let (&container_key, container) = self
            .containers
            .iter()
            .find(|(_, container)| mac1_matches(macced, mac1, &container.mac1_key))?;
        let dst = container.addr?;
        if !self.claim(sender, container_key, Target::Unbound(src), Some(dst), now) {
            warn!("Session index {sender:#x} is taken, dropping the handshake from {src}");
            return None;
        }
        self.unbound.insert(src, (container_key, now));
        Some(dst)
    }

    /// A cookie reply or transport data from a container, which goes to the peer that chose the
    /// session index.
    fn to_index(&self, src: SocketAddr, index: u32, now: Instant) -> Option<SocketAddr> {
        self.indices
            .get(&index)?
            .iter()
            .filter(|index| index.expires > now)
            .find_map(|index| match index.target {
                Target::Peer(id) => {
                    let peer = self.peers.get(&id)?;
                    (peer.container == Some(src)).then_some(peer.addr?)
                }
                Target::Unbound(addr) => (index.via == Some(src)).then_some(addr),
            })
    }

    /// Remembers that a peer of a container chose a session index, unless another peer of the
    /// container still uses it.
    fn claim(
        &mut self,
        index: u32,
        container_key: Key,
        target: Target,
        via: Option<SocketAddr>,
        now: Instant,
    ) -> bool {
        let indices = self.indices.entry(index).or_default();
        indices.retain(|index| index.expires > now);
        let existing = indices
            .iter_mut()
            .find(|index| index.container_key == container_key);
        match existing {
            Some(existing) if existing.target != target => false,
            Some(existing) => {
                existing.via = via;
                existing.expires = now + INDEX_LIFETIME;
                true
            }
            None => {
                indices.push(Index {
                    container_key,
                    target,
                    via,
                    expires: now + INDEX_LIFETIME,
                });
                true
            }
        }
    }

    /// Keeps only the session indices for which `keep` is true.
    fn retain_indices(&mut self, keep: impl Fn(&Index) -> bool) {
        self.indices.retain(|_, indices| {
            indices.retain(&keep);
            !indices.is_empty()
        });
    }

    /// Forgets expired session indices and players whose handshakes weren't answered.
    fn sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|last| now.duration_since(last) < SWEEP_INTERVAL)
        {
            return;
        }
        self.last_sweep = Some(now);
        self.retain_indices(|index| index.expires > now);
        self.unbound
            .retain(|_, (_, since)| now.duration_since(*since) < INDEX_LIFETIME);
    }
}

async fn relay(socket: UdpSocket, router: Arc<Mutex<Router>>) {
    let local = match socket.local_addr() {
        Ok(local) => local,
        Err(e) => {
            error!("Relay socket has no address: {e}");
            return;
        }
    };
    let mut buf = vec![0; MAX_DATAGRAM];
    loop {
        let (len, src) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            Err(e) => {
                // E.g. an ICMP port unreachable from a previous send, which must not end the relay.
                debug!("Relay on {local} failed to receive: {e}");
                continue;
            }
        };
        let src = canonical(src);
        let datagram = &buf[..len];

        let dst = router.lock().unwrap().route(src, datagram, Instant::now());
        let Some(dst) = dst else {
            debug!("Relay on {local} dropped {len} bytes from {src}");
            continue;
        };
        if let Err(e) = socket.send_to(datagram, for_socket(dst, local)).await {
            debug!("Relay on {local} failed to send to {dst}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEVICE_KEY: Key = [7; 32];
    const OTHER_DEVICE_KEY: Key = [6; 32];
    const PLAYER_KEY: Key = [8; 32];
    const OTHER_PLAYER_KEY: Key = [5; 32];
    const CONTAINER_KEY: Key = [9; 32];
    const OTHER_CONTAINER_KEY: Key = [4; 32];

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn with_mac1(mut msg: Vec<u8>, mac1_offset: usize, public_key: &Key) -> Vec<u8> {
        let mac1 = mac1(&msg[..mac1_offset], &mac1_key(public_key));
        msg[mac1_offset..mac1_offset + 16].copy_from_slice(&mac1);
        msg
    }

    /// A handshake initiation to the peer with `public_key`, choosing the index `sender`.
    fn initiation(public_key: &Key, sender: u32) -> Vec<u8> {
        let mut msg = vec![0; HANDSHAKE_INIT_LEN];
        msg[0] = HANDSHAKE_INIT;
        msg[4..8].copy_from_slice(&sender.to_le_bytes());
        with_mac1(msg, HANDSHAKE_INIT_MAC1, public_key)
    }

    /// A handshake response to the peer with `public_key`, which chose the index `receiver`.
    fn response(public_key: &Key, sender: u32, receiver: u32) -> Vec<u8> {
        let mut msg = vec![0; HANDSHAKE_RESP_LEN];
        msg[0] = HANDSHAKE_RESP;
        msg[4..8].copy_from_slice(&sender.to_le_bytes());
        msg[8..12].copy_from_slice(&receiver.to_le_bytes());
        with_mac1(msg, HANDSHAKE_RESP_MAC1, public_key)
    }

    /// Transport data for the session with the index `receiver`.
    fn data(receiver: u32) -> Vec<u8> {
        let mut msg = vec![0; TRANSPORT_DATA_MIN_LEN];
        msg[0] = TRANSPORT_DATA;
        msg[4..8].copy_from_slice(&receiver.to_le_bytes());
        msg
    }

    const DEVICE: &str = "192.168.188.29:51820";
    const OTHER_DEVICE: &str = "192.168.188.30:51820";
    const CONTAINER: &str = "203.0.113.5:40000";
    const OTHER_CONTAINER: &str = "203.0.113.6:40000";
    const PLAYER: &str = "198.51.100.7:43210";
    const OTHER_PLAYER: &str = "198.51.100.8:43210";

    /// A router relaying two devices and two players of one container, one more device of
    /// another container. The devices are connected to their containers.
    fn router(now: Instant) -> Router {
        let mut router = Router::default();
        router.add(
            RelayId::Device(1),
            &DEVICE_KEY,
            Some(addr(DEVICE)),
            &CONTAINER_KEY,
            None,
        );
        router.add(
            RelayId::Device(2),
            &OTHER_DEVICE_KEY,
            Some(addr(OTHER_DEVICE)),
            &OTHER_CONTAINER_KEY,
            None,
        );
        router.add(RelayId::Player(1), &PLAYER_KEY, None, &CONTAINER_KEY, None);
        router.add(
            RelayId::Player(2),
            &OTHER_PLAYER_KEY,
            None,
            &CONTAINER_KEY,
            None,
        );
        // Both devices chose the index 1, which is fine for peers of different containers.
        for (device, container, key) in [
            (DEVICE, CONTAINER, DEVICE_KEY),
            (OTHER_DEVICE, OTHER_CONTAINER, OTHER_DEVICE_KEY),
        ] {
            assert_eq!(
                router.route(addr(container), &initiation(&key, 100), now),
                Some(addr(device))
            );
        }
        assert_eq!(
            router.route(addr(DEVICE), &response(&CONTAINER_KEY, 1, 100), now),
            Some(addr(CONTAINER))
        );
        assert_eq!(
            router.route(
                addr(OTHER_DEVICE),
                &response(&OTHER_CONTAINER_KEY, 1, 100),
                now
            ),
            Some(addr(OTHER_CONTAINER))
        );
        router
    }

    #[test]
    fn relays_between_devices_and_their_containers() {
        let now = Instant::now();
        let mut router = router(now);
        assert_eq!(
            router.route(addr(DEVICE), &data(100), now),
            Some(addr(CONTAINER))
        );
        assert_eq!(
            router.route(addr(CONTAINER), &data(1), now),
            Some(addr(DEVICE))
        );
        assert_eq!(
            router.route(addr(OTHER_CONTAINER), &data(1), now),
            Some(addr(OTHER_DEVICE))
        );
        // Unknown indices and garbage go nowhere.
        assert_eq!(router.route(addr(CONTAINER), &data(2), now), None);
        assert_eq!(router.route(addr(CONTAINER), b"garbage", now), None);
    }

    #[test]
    fn device_index_is_learned_only_from_its_address() {
        let now = Instant::now();
        let mut router = router(now);
        // A made-up handshake to the container from elsewhere doesn't take the device's index.
        assert_eq!(
            router.route(addr(PLAYER), &initiation(&CONTAINER_KEY, 1), now),
            None
        );
        assert_eq!(
            router.route(addr(CONTAINER), &data(1), now),
            Some(addr(DEVICE))
        );
    }

    #[test]
    fn follows_device_port() {
        let now = Instant::now();
        let mut router = router(now);
        let moved = addr("192.168.188.29:1234");
        assert_eq!(router.route(moved, &data(100), now), Some(addr(CONTAINER)));
        assert_eq!(router.route(addr(CONTAINER), &data(1), now), Some(moved));
    }

    #[test]
    fn learns_players_from_the_containers_answers() {
        let now = Instant::now();
        let mut router = router(now);

        // Both players choose the same index for the same container. The second has to wait.
        assert_eq!(
            router.route(addr(PLAYER), &initiation(&CONTAINER_KEY, 7), now),
            Some(addr(CONTAINER))
        );
        assert_eq!(
            router.route(addr(OTHER_PLAYER), &initiation(&CONTAINER_KEY, 7), now),
            None
        );

        // The container's answer names the player, so it is known from now on.
        assert_eq!(
            router.route(addr(CONTAINER), &response(&PLAYER_KEY, 200, 7), now),
            Some(addr(PLAYER))
        );
        assert_eq!(
            router.route(addr(PLAYER), &data(200), now),
            Some(addr(CONTAINER))
        );
        assert_eq!(
            router.route(addr(CONTAINER), &data(7), now),
            Some(addr(PLAYER))
        );

        // The other player retries with another index.
        assert_eq!(
            router.route(addr(OTHER_PLAYER), &initiation(&CONTAINER_KEY, 8), now),
            Some(addr(CONTAINER))
        );
        assert_eq!(
            router.route(addr(CONTAINER), &response(&OTHER_PLAYER_KEY, 201, 8), now),
            Some(addr(OTHER_PLAYER))
        );
        assert_eq!(
            router.route(addr(CONTAINER), &data(8), now),
            Some(addr(OTHER_PLAYER))
        );
        assert_eq!(
            router.route(addr(CONTAINER), &data(7), now),
            Some(addr(PLAYER))
        );

        // The container starting a handshake reaches the player at its known address.
        assert_eq!(
            router.route(addr(CONTAINER), &initiation(&PLAYER_KEY, 202), now),
            Some(addr(PLAYER))
        );
    }

    #[test]
    fn player_roams_with_its_next_handshake() {
        let now = Instant::now();
        let mut router = router(now);
        router.route(addr(PLAYER), &initiation(&CONTAINER_KEY, 7), now);
        router.route(addr(CONTAINER), &response(&PLAYER_KEY, 200, 7), now);

        let roamed = addr("198.51.100.9:5555");
        assert_eq!(
            router.route(roamed, &initiation(&CONTAINER_KEY, 9), now),
            Some(addr(CONTAINER))
        );
        assert_eq!(
            router.route(addr(CONTAINER), &response(&PLAYER_KEY, 203, 9), now),
            Some(roamed)
        );
        assert_eq!(router.route(addr(CONTAINER), &data(9), now), Some(roamed));
        // The old address is not the player's anymore.
        assert_eq!(router.route(addr(PLAYER), &data(203), now), None);
    }

    #[test]
    fn made_up_handshakes_to_a_player_only_move_its_own_container() {
        let now = Instant::now();
        let mut router = router(now);
        // A player knows its own key, so it can pretend to be the container towards itself.
        assert_eq!(
            router.route(addr(PLAYER), &initiation(&PLAYER_KEY, 1), now),
            None
        );
        let impostor = addr("198.51.100.66:1");
        router.route(impostor, &initiation(&PLAYER_KEY, 1), now);
        // The device's traffic and other players' handshakes still reach the real container.
        assert_eq!(
            router.route(addr(DEVICE), &data(100), now),
            Some(addr(CONTAINER))
        );
        assert_eq!(
            router.route(addr(OTHER_PLAYER), &initiation(&CONTAINER_KEY, 8), now),
            Some(addr(CONTAINER))
        );
    }

    #[test]
    fn remembers_when_devices_were_seen() {
        let now = Instant::now();
        let mut router = router(now);
        assert_eq!(router.peers[&RelayId::Device(1)].last_seen, Some(now));
        // A player is seen only once its address is known.
        assert_eq!(router.peers[&RelayId::Player(1)].last_seen, None);

        let later = now + Duration::from_secs(10);
        router.route(addr(DEVICE), &data(100), later);
        assert_eq!(router.peers[&RelayId::Device(1)].last_seen, Some(later));
        // Datagrams from the container don't count for the device.
        router.route(addr(CONTAINER), &data(1), later + Duration::from_secs(1));
        assert_eq!(router.peers[&RelayId::Device(1)].last_seen, Some(later));
    }

    #[test]
    fn indices_expire() {
        let now = Instant::now();
        let mut router = router(now);
        let later = now + INDEX_LIFETIME + Duration::from_secs(1);
        assert_eq!(router.route(addr(CONTAINER), &data(1), later), None);
        // An expired index may be chosen by another peer of the container.
        assert_eq!(
            router.route(addr(PLAYER), &initiation(&CONTAINER_KEY, 1), later),
            Some(addr(CONTAINER))
        );
    }

    #[test]
    fn stopped_peers_are_forgotten() {
        let now = Instant::now();
        let mut router = router(now);
        router.remove(RelayId::Device(1));
        assert_eq!(router.route(addr(CONTAINER), &data(1), now), None);
        assert_eq!(router.route(addr(DEVICE), &data(100), now), None);
        // The container is still known through its players.
        assert!(router.containers.contains_key(&CONTAINER_KEY));
        router.remove(RelayId::Player(1));
        router.remove(RelayId::Player(2));
        assert!(!router.containers.contains_key(&CONTAINER_KEY));
        assert!(router.containers.contains_key(&OTHER_CONTAINER_KEY));
        router.remove(RelayId::Device(2));
        assert!(router.containers.is_empty());
        assert!(router.indices.is_empty());
    }

    #[test]
    fn device_traffic_goes_to_the_initial_container_address_first() {
        let now = Instant::now();
        let mut router = Router::default();
        let access = addr("203.0.113.5:8080");
        router.add(
            RelayId::Device(1),
            &DEVICE_KEY,
            Some(addr(DEVICE)),
            &CONTAINER_KEY,
            Some(access),
        );
        assert_eq!(
            router.route(addr(DEVICE), &initiation(&CONTAINER_KEY, 1), now),
            Some(access)
        );
    }

    #[test]
    fn maps_ipv4_for_dual_stack_socket() {
        let v4 = addr("192.168.188.29:51820");
        assert_eq!(
            for_socket(v4, addr("[::]:51821")),
            addr("[::ffff:192.168.188.29]:51820")
        );
        assert_eq!(for_socket(v4, addr("0.0.0.0:51821")), v4);
    }

    #[tokio::test]
    async fn relays_between_device_and_container() {
        let device = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let container = tokio::net::UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let socket = UdpSocket::from_std(bind(0).unwrap()).unwrap();
        let port = socket.local_addr().unwrap().port();
        let router = Arc::new(Mutex::new(Router::default()));
        let mut device_addr = device.local_addr().unwrap();
        // The relay expects the device on its WireGuard port, but follows it to the test's.
        device_addr.set_port(types::IOT_DEVICE_WG_PORT);
        router.lock().unwrap().add(
            RelayId::Device(1),
            &DEVICE_KEY,
            Some(device_addr),
            &CONTAINER_KEY,
            None,
        );
        tokio::spawn(relay(socket, router));

        let relay_addr: SocketAddr = ("127.0.0.1".parse::<IpAddr>().unwrap(), port).into();
        let mut buf = [0; 256];

        // The device hasn't sent anything yet, so the relay sends to its WireGuard port, which
        // the test's socket isn't on. Let the device announce its port first.
        let hello = initiation(&CONTAINER_KEY, 1);
        container
            .send_to(&initiation(&DEVICE_KEY, 2), relay_addr)
            .await
            .unwrap();
        device.send_to(&hello, relay_addr).await.unwrap();
        let (len, _) = container.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], hello.as_slice());

        let reply = data(1);
        container.send_to(&reply, relay_addr).await.unwrap();
        let (len, from) = device.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..len], reply.as_slice());
        assert_eq!(from.port(), port);
    }
}
