//! CoAP inside the WireGuard tunnel: the server for the capsule's resources and the client for
//! the requests the capsule sends to the other devices.
//!
//! Ariel OS's CoAP server only runs on its own network stack, so this is adapted from
//! `ariel-os-coap`'s `transport_udp.rs` and `udp_nal` (MIT OR Apache-2.0), bound to the tunnel's
//! stack instead.

use core::future::poll_fn;
use core::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

use ariel_os::log::{Debug2Format, info, warn};
use ariel_os::reexports::embassy_net::udp::{self, PacketMetadata, UdpSocket};
use ariel_os::reexports::embassy_net::{IpAddress, IpEndpoint, Stack};
use coap_handler_implementations::ReportingHandlerBuilder as _;
use embassy_futures::join::join;
use embedded_io_async::ErrorKind;

use types::COAP_PORT;

use crate::vm::{self, Vm};

/// Largest CoAP message embedded-nal-coap sends or receives; larger datagrams couldn't be
/// processed anyway, so the socket doesn't buffer them.
const MAX_MESSAGE_LEN: usize = 1152;

/// Serves the capsule in `vm` on CoAP-over-UDP on the tunnel's stack and sends its requests,
/// indefinitely.
///
/// The socket outlives tunnels going up and down; it just doesn't receive anything while there's
/// no tunnel address.
pub async fn run(stack: Stack<'_>, vm: Vm<'_>) -> ! {
    let mut rx_meta = [PacketMetadata::EMPTY; 2];
    let mut rx_buffer = [0; MAX_MESSAGE_LEN];
    let mut tx_meta = [PacketMetadata::EMPTY; 2];
    let mut tx_buffer = [0; MAX_MESSAGE_LEN];

    let mut socket = UdpSocket::new(
        stack,
        &mut rx_meta,
        &mut rx_buffer,
        &mut tx_meta,
        &mut tx_buffer,
    );
    socket.bind(COAP_PORT).unwrap();
    let mut socket = UnconnectedUdp { socket };

    let mut handler = vm.clone().with_wkc();

    // One request at a time is enough: `vm::run_client` sends them one after the other.
    let coap = embedded_nal_coap::CoAPShared::<1>::new();
    let (client, server) = coap.split();

    info!("Tunnel CoAP server is ready");
    let serve = async {
        loop {
            // Sending fails e.g. when the tunnel goes down while responding; that must not take
            // down the server.
            if let Err(err) = server
                .run(&mut socket, &mut handler, &mut ariel_os::random::fast_rng())
                .await
            {
                warn!("Tunnel CoAP server: {:?}", Debug2Format(&err));
            }
        }
    };
    join(serve, vm::run_client(vm, client)).await.0
}

/// A UDP socket bound to a port, usable through [`embedded_nal_async::UnconnectedUdp`].
struct UnconnectedUdp<'a> {
    socket: UdpSocket<'a>,
}

impl embedded_nal_async::UnconnectedUdp for UnconnectedUdp<'_> {
    type Error = ErrorKind;

    async fn send(
        &mut self,
        local: SocketAddr,
        remote: SocketAddr,
        buf: &[u8],
    ) -> Result<(), ErrorKind> {
        let remote_endpoint = udp::UdpMetadata {
            local_address: if local.ip().is_unspecified() {
                None
            } else {
                Some(IpEndpoint::from(local).addr)
            },
            ..IpEndpoint::from(remote).into()
        };
        poll_fn(|cx| self.socket.poll_send_to(buf, remote_endpoint, cx))
            .await
            .map_err(|err| match err {
                udp::SendError::NoRoute => ErrorKind::AddrNotAvailable,
                udp::SendError::PacketTooLarge => ErrorKind::OutOfMemory,
                udp::SendError::SocketNotBound => ErrorKind::Other,
            })
    }

    async fn receive_into(
        &mut self,
        buf: &mut [u8],
    ) -> Result<(usize, SocketAddr, SocketAddr), ErrorKind> {
        let (size, metadata) = poll_fn(|cx| self.socket.poll_recv_from(buf, cx))
            .await
            .map_err(|udp::RecvError::Truncated| ErrorKind::Other)?;
        let local = IpEndpoint {
            addr: metadata
                .local_address
                .expect("Local address is always populated on receive"),
            port: self.socket.endpoint().port,
        };
        Ok((
            size,
            to_socket_addr(local),
            to_socket_addr(metadata.endpoint),
        ))
    }
}

fn to_socket_addr(endpoint: IpEndpoint) -> SocketAddr {
    match endpoint.addr {
        IpAddress::Ipv4(addr) => SocketAddr::V4(SocketAddrV4::new(addr, endpoint.port)),
        IpAddress::Ipv6(addr) => SocketAddr::V6(SocketAddrV6::new(addr, endpoint.port, 0, 0)),
    }
}
