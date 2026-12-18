use crate::DbPool;
use crate::GZCTF_CONF;
use crate::vm_status;
use crate::relay::{Endpoints, RELAY_PORT, RELAY_PUBLIC_HOST, RELAYS, RelayId, relay_host};
use crate::utils::{get_container_by_id, ip_to_bytes};
use coap::router::response::{IntoResponse, Response, StatusCode};
use coap::request::{CoapOption, Method, RequestBuilder, Status};
use coap::{
    Server, UdpCoAPClient,
    router::{
        Router,
        extract::{Cbor, State},
        post,
    },
};
use std::sync::Arc;
use webrtc_dtls::cipher_suite::CipherSuiteId;
use webrtc_dtls::listener::listen;
use diesel::RunQueryDsl;
use diesel::dsl::insert_into;
use diesel::prelude::*;
use ipnet::IpNet;
use std::env;
use std::iter;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::LazyLock;
use types::models::{Challenge, Container, IoTDevice, NewPlayer, Player};
use types::schema::containers::dsl::containers;
use types::schema::iot_devices;
use types::schema::iot_devices::dsl::iot_devices as iot_devices_dsl;
use types::schema::iot_devices::{id, reserved_id};
use types::schema::{challenge_payloads, challenges, payloads, players};
use types::{
    AddPlayerRequest, AddPlayerResponse, ContainerUpRequest, ContainerUpResponse,
    IoTDeviceConnection, VmStatus, host_port,
};

/// Network of the WireGuard tunnels, [`DEFAULT_WG_NETWORK`] unless overridden by `WG_NETWORK`.
/// An IPv6 network, e.g. a unique local `fdfd:ca7d:2333::/64`, makes the tunnels IPv6 only.
static WG_NETWORK: LazyLock<IpNet> = LazyLock::new(|| {
    env::var("WG_NETWORK")
        .as_deref()
        .unwrap_or(DEFAULT_WG_NETWORK)
        .parse()
        .expect("WG_NETWORK must be a network like 10.42.0.0/24 or fdfd:ca7d:2333::/64")
});
const DEFAULT_WG_NETWORK: &str = "10.42.0.0/24";

/// Base URL of GZ::CTF for the containers, which check the players' logins there. `GZCTF_HOST`
/// may only be reachable from the dealer, so `GZCTF_PUBLIC_URL` can override it. Like
/// `GZCTF_HOST`, it may be just a host (with a port), which is then reached by `http://`.
static GZCTF_PUBLIC_URL: LazyLock<String> = LazyLock::new(|| match env::var("GZCTF_PUBLIC_URL") {
    Ok(url) if url.contains("://") => url,
    Ok(host) => format!("http://{host}"),
    Err(_) => GZCTF_CONF.base_path.clone(),
});

/// The host addresses of `network`, in the order they are handed out. ipnet already leaves out
/// an IPv4 network's network and broadcast address, but not an IPv6 network's network address
/// (the subnet-router anycast address).
fn hosts(network: IpNet) -> impl Iterator<Item = IpAddr> {
    network.hosts().filter(move |ip| *ip != network.network())
}

pub(crate) use types::COAP_PORT;

/// Address the CoAP server listens on. On Linux, this also accepts IPv4 unless
/// `net.ipv6.bindv6only` is set.
const COAP_BIND_ADDRESS: Ipv6Addr = Ipv6Addr::UNSPECIFIED;
/// Address the CoAP server listens on if IPv6 is unavailable, e.g. in a container without it.
const COAP_FALLBACK_BIND_ADDRESS: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

/// URL of a CoAP resource of an IoT device.
pub(crate) fn device_url(ip: IpAddr, path: &str) -> String {
    format!("coap://{}/{path}", SocketAddr::new(ip, COAP_PORT))
}

async fn challenge_up(
    Cbor(container_up_request): Cbor<ContainerUpRequest>,
    State(pool): State<DbPool>,
) -> Response {
    let gz_container = match get_container_by_id(&container_up_request.container_id).await {
        Ok(container) => container,
        Err(err) => {
            error!(
                "Failed to get container by id {} : {}",
                container_up_request.container_id, err
            );
            return Response::new()
                .set_status_code(StatusCode::NotFound)
                .set_payload(b"Container not found".to_vec());
        }
    };

    // The container is the first host, its IoT devices the following ones.
    let mut hosts = hosts(*WG_NETWORK);
    let Some(me) = hosts.next() else {
        error!("WG_NETWORK {} has no host addresses", *WG_NETWORK);
        return Response::new()
            .set_status_code(StatusCode::ServiceUnavailable)
            .set_payload(b"No addresses in WireGuard network".to_vec());
    };

    info!("Container IP: {me}");

    let container_ip = gz_container.ip.unwrap();
    let container_port = gz_container.port.unwrap();

    // Resolve container ip and port from domain and port
    let container_host = host_port(&container_ip, container_port);
    let addresses: Vec<SocketAddr> = match container_host.to_socket_addrs() {
        Ok(addresses) => addresses.collect(),
        Err(err) => {
            error!("Failed to resolve container {container_host}: {err}");
            vec![]
        }
    };
    let Some(&first_address) = addresses.first() else {
        return Response::new()
            .set_status_code(StatusCode::ServiceUnavailable)
            .set_payload(b"Container address does not resolve".to_vec());
    };

    let mut connection = pool
        .get()
        .expect("Failed to get database connection from pool");

    let challenge_id = gz_container.challenge.as_ref().unwrap().id.unwrap();

    let started_at = gz_container.started_at.unwrap();

    let team = gz_container.team.unwrap();
    let (team_id, team_name) = (team.id.unwrap(), team.name.unwrap());

    let challenges = match challenges::table
        .filter(challenges::id.eq(challenge_id))
        .load::<Challenge>(&mut connection)
    {
        Ok(c) => c,
        Err(_) => {
            error!("Failed to load challenge");
            return Response::new()
                .set_status_code(StatusCode::ServiceUnavailable)
                .set_payload(b"Challenge not found".to_vec());
        }
    };

    let challenge = match challenges.first() {
        Some(c) => c,
        None => {
            warn!(
                "No iot device information found for container {}",
                container_up_request.container_id
            );
            return Cbor(ContainerUpResponse {
                iot_devices: vec![],
                relay_port: *RELAY_PORT,
                wg_ip: me,
                wg_prefix_len: WG_NETWORK.prefix_len(),
                team_id,
                gzctf_url: GZCTF_PUBLIC_URL.clone(),
            })
            .into_response();
        }
    };

    let mut devices = match iot_devices::table
        .filter(iot_devices::reserved_id.is_null())
        .load::<IoTDevice>(&mut connection)
    {
        Ok(dev) => {
            let online: Vec<IoTDevice> = dev
                .into_iter()
                .filter(|d| {
                    crate::reachability::reachability(d.id).is_some_and(|r| r.reachable)
                })
                .take(challenge.num_iot_devices as usize)
                .collect();
            if online.len() < challenge.num_iot_devices as usize {
                debug!("Not enough online devices: {}", online.len());
                return Response::new()
                    .set_status_code(StatusCode::ServiceUnavailable)
                    .set_payload(b"Not enough online devices".to_vec());
            }
            online
        }
        Err(err) => {
            error!("Error loading devices: {err}");
            vec![]
        }
    };

    match insert_into(containers)
        .values(Container {
            id: container_up_request.container_id.clone(),
            challenge_id,
            ip: container_ip,
            port: container_port,
            wg_ip: ip_to_bytes(me),
            wg: container_up_request.wg.to_vec(),
            started_at: started_at as i64,
            stopped_at: None,
            team_id,
            team_name,
        })
        .execute(&mut connection)
    {
        Ok(_) => (),
        Err(e) => {
            error!("Failed to insert container: {}", e);
            return Response::new()
                .set_status_code(StatusCode::ServiceUnavailable)
                .set_payload(b"Failed to insert container".to_vec());
        }
    }

    // One program per device, devices beyond the payloads' counts run none.
    let programs: Vec<Vec<u8>> = match challenge_payloads::table
        .inner_join(payloads::table)
        .filter(challenge_payloads::challenge_id.eq(challenge.id))
        .order(payloads::id)
        .select((challenge_payloads::count, payloads::data))
        .load::<(i32, Vec<u8>)>(&mut connection)
    {
        Ok(p) => p
            .into_iter()
            .flat_map(|(count, data)| iter::repeat_n(data, count.max(0) as usize))
            .collect(),
        Err(err) => {
            error!(
                "Failed to load payloads of challenge {}: {err}",
                challenge.id
            );
            vec![]
        }
    };
    if programs.len() > devices.len() {
        warn!(
            "Challenge {} has payloads for {} devices, but only {} IoT devices",
            challenge.id,
            programs.len(),
            devices.len()
        );
    }

    let iot_ips: Vec<IpAddr> = hosts.take(challenge.num_iot_devices as usize).collect();
    if iot_ips.len() < challenge.num_iot_devices as usize {
        error!(
            "WG_NETWORK {} is too small for {} IoT devices",
            *WG_NETWORK, challenge.num_iot_devices
        );
        return Response::new()
            .set_status_code(StatusCode::ServiceUnavailable)
            .set_payload(b"Not enough addresses in WireGuard network".to_vec());
    }

    let device_ids: Vec<i32> = devices.iter().map(|device| device.id).collect();

    debug!("IoT IPs: {:?}", iot_ips);

    devices = diesel::update(iot_devices_dsl)
        .filter(id.eq_any(&device_ids))
        .set(reserved_id.eq(&container_up_request.container_id))
        .get_results(&mut connection)
        .expect("Failed to reserve IoT devices for container");

    let new_devices = (0..challenge.num_iot_devices as usize)
        .map_while(|n| {
            let mut device = devices[n].clone();
            let iot_ip = iot_ips[n];

            let ip = if device.ip.len() == 4 {
                IpAddr::V4(Ipv4Addr::from_octets(
                    device.ip.as_slice().try_into().unwrap(),
                ))
            } else if device.ip.len() == 16 {
                IpAddr::V6(Ipv6Addr::from_octets(
                    device.ip.as_slice().try_into().unwrap(),
                ))
            } else {
                error!(
                    "Invalid IP length for device {}: {:?}",
                    device.id, device.ip
                );
                return None;
            };

            let vm_url = device_url(ip, "vm");
            let url = device_url(ip, "connect");
            let program = programs.get(n).cloned();

            // The device and the container can't reach each other, so the dealer relays their
            // WireGuard. Until the container sends its first handshake, the device's datagrams
            // go to the container's access address.
            let endpoints = Endpoints {
                peer_key: &device.wg,
                peer: Some(SocketAddr::new(ip, types::IOT_DEVICE_WG_PORT)),
                container_key: &container_up_request.wg,
                container: Some(first_address),
            };
            let relay_port = match RELAYS.start(RelayId::Device(device.id), endpoints) {
                Ok(port) => port,
                Err(e) => {
                    error!("Failed to start relay for device {}: {e}", device.id);
                    return None;
                }
            };
            let relay_host = match relay_host(ip) {
                Ok(host) => host,
                Err(e) => {
                    error!("No route to device {} at {ip}: {e}", device.id);
                    RELAYS.stop(RelayId::Device(device.id));
                    return None;
                }
            };
            let endpoint = SocketAddr::new(relay_host, relay_port);

            let c = IoTDeviceConnection {
                wg_public_key: container_up_request.wg,
                wg_ip: iot_ip,
                wg_port: types::IOT_DEVICE_WG_PORT,
                endpoint,
                devices: iot_ips.clone(),
            };

            let data = minicbor::to_vec(c).unwrap();
            let device_id = device.id;

            tokio::task::spawn(async move {
                // `/connect` starts whatever program the device holds, so the upload has to finish
                // first. Without a payload, a program left over (e.g. from a missed
                // `/disconnect`) is removed. Either way, the tunnel is established regardless.
                let vm_response = match program {
                    Some(program) => {
                        info!(
                            "Sending VM program of {} bytes to device {device_id} at {vm_url}",
                            program.len()
                        );
                        // Size1 tells the device the total size up front, so it can allocate the
                        // program at once instead of growing it block by block.
                        let size1 = (program.len() as u32).to_be_bytes();
                        let size1 = size1.iter().skip_while(|b| **b == 0).copied().collect();
                        let request = RequestBuilder::new("vm", Method::Put)
                            .domain(ip.to_string())
                            .options(vec![(CoapOption::Size1, size1)])
                            .data(Some(program))
                            .build();
                        match UdpCoAPClient::new(SocketAddr::new(ip, COAP_PORT)).await {
                            Ok(client) => client.send(request).await,
                            Err(e) => Err(e),
                        }
                    }
                    None => {
                        info!("No VM program for device {device_id}, deleting {vm_url}");
                        UdpCoAPClient::delete(&vm_url).await
                    }
                };
                let upload_failed = match vm_response {
                    Ok(response) if response.get_status().is_error() => {
                        let message = match response.get_status() {
                            Status::RequestEntityTooLarge => {
                                "Program too large for the device's memory".to_string()
                            }
                            Status::RequestEntityIncomplete => {
                                "Upload failed, blocks of the program got lost".to_string()
                            }
                            status => format!("Device rejected the program: {status:?}"),
                        };
                        vm_status::upload_failed(device_id, message);
                        true
                    }
                    Ok(response) => {
                        info!(
                            "Device {device_id} answered the VM request with {:?}",
                            response.get_status()
                        );
                        false
                    }
                    Err(err) => {
                        vm_status::upload_failed(device_id, format!("Upload failed: {err}"));
                        true
                    }
                };

                match UdpCoAPClient::post(&url, data).await {
                    Ok(response) if response.get_status().is_error() => error!(
                        "Device {device_id} rejected the connection: {:?}",
                        response.get_status()
                    ),
                    // The device answers with the state of its VM after starting it.
                    Ok(response) => match minicbor::decode::<VmStatus>(&response.message.payload) {
                        Ok(status) => vm_status::status(device_id, status, !upload_failed),
                        Err(e) => warn!(
                            "Device {device_id} sent no VM status on connecting, outdated firmware? {e}"
                        ),
                    },
                    Err(err) => error!("Error connecting to device {device_id}: {err}"),
                }
            });

            device.wg_ip = Some(ip_to_bytes(iot_ip));
            if let Err(e) = diesel::update(iot_devices_dsl.find(device.id))
                .set(iot_devices::wg_ip.eq(&device.wg_ip))
                .execute(&mut connection)
            {
                error!(
                    "Failed to store WireGuard IP of device {}: {}",
                    device.id, e
                );
            }
            Some(device)
        })
        .collect();

    debug!("New devices: {:?}", new_devices);

    tokio::task::spawn(async move {
        crate::description::update_all(&pool).await;
    });

    Cbor(ContainerUpResponse {
        iot_devices: new_devices,
        relay_port: *RELAY_PORT,
        wg_ip: me,
        wg_prefix_len: WG_NETWORK.prefix_len(),
        team_id,
        gzctf_url: GZCTF_PUBLIC_URL.clone(),
    })
    .into_response()
}

fn error_response(status: StatusCode, message: &str) -> Response {
    Response::new()
        .set_status_code(status)
        .set_payload(message.as_bytes().to_vec())
}

/// Relays the WireGuard of a player to a running container, which asks for it when the player
/// adds their key. Asking again for the same key returns the same relay.
async fn add_player(Cbor(request): Cbor<AddPlayerRequest>, State(pool): State<DbPool>) -> Response {
    let mut connection = pool
        .get()
        .expect("Failed to get database connection from pool");

    let container = match containers
        .find(&request.container_id)
        .filter(types::schema::containers::stopped_at.is_null())
        .first::<Container>(&mut connection)
        .optional()
    {
        Ok(Some(container)) => container,
        Ok(None) => return error_response(StatusCode::NotFound, "Container not running"),
        Err(e) => {
            error!("Failed to load container {}: {e}", request.container_id);
            return error_response(StatusCode::ServiceUnavailable, "Failed to load container");
        }
    };

    let existing = players::table
        .filter(players::container_id.eq(&container.id))
        .filter(players::wg.eq(request.wg.as_slice()))
        .first::<Player>(&mut connection)
        .optional();
    let player = match existing {
        Ok(Some(player)) => player,
        Ok(None) => match insert_into(players::table)
            .values(NewPlayer {
                container_id: container.id.clone(),
                wg: request.wg.to_vec(),
            })
            .get_result::<Player>(&mut connection)
        {
            Ok(player) => player,
            Err(e) => {
                error!("Failed to insert player: {e}");
                return error_response(StatusCode::ServiceUnavailable, "Failed to insert player");
            }
        },
        Err(e) => {
            error!("Failed to load player: {e}");
            return error_response(StatusCode::ServiceUnavailable, "Failed to load player");
        }
    };

    // A player relayed already, e.g. restored after a restart, keeps the addresses the relay
    // learned.
    let relay_id = RelayId::Player(player.id);
    let relay_port = if RELAYS.is_relayed(relay_id) {
        *RELAY_PORT
    } else {
        let endpoints = Endpoints {
            peer_key: &player.wg,
            peer: None,
            container_key: &container.wg,
            container: None,
        };
        match RELAYS.start(relay_id, endpoints) {
            Ok(port) => port,
            Err(e) => {
                error!("Failed to start relay for player {}: {e}", player.id);
                return error_response(StatusCode::ServiceUnavailable, "Relay unavailable");
            }
        }
    };

    Cbor(AddPlayerResponse {
        relay_port,
        public_host: RELAY_PUBLIC_HOST.clone(),
    })
    .into_response()
}

/// Hex-encoded master secret for DTLS PSK derivation, shared with the challenge containers.
static COAP_MASTER_SECRET: LazyLock<Option<Vec<u8>>> = LazyLock::new(|| {
    env::var("COAP_MASTER_SECRET").ok().and_then(|hex| {
        if hex.is_empty() {
            return None;
        }
        let bytes = hex::decode(&hex).expect("COAP_MASTER_SECRET must be valid hex");
        assert!(
            bytes.len() >= 16,
            "COAP_MASTER_SECRET must be at least 16 bytes (32 hex chars)"
        );
        Some(bytes)
    })
});

pub(crate) async fn coap_main(pool: DbPool) -> () {
    let router = Router::from_state(pool)
        .route("/challenge_up", post(challenge_up))
        .route("/add_player", post(add_player));

    let mut addr = SocketAddr::from((COAP_BIND_ADDRESS, COAP_PORT));

    let server = if let Some(master_secret) = COAP_MASTER_SECRET.clone() {
        let dtls_config = webrtc_dtls::config::Config {
            psk: Some(Arc::new(move |client_identity: &[u8]| {
                let container_id = String::from_utf8_lossy(client_identity);
                Ok(types::derive_psk(&master_secret, &container_id).to_vec())
            })),
            psk_identity_hint: Some(b"iot-dealer".to_vec()),
            cipher_suites: vec![CipherSuiteId::Tls_Psk_With_Aes_128_Ccm_8],
            ..Default::default()
        };
        let listener = listen(format!("{addr}"), dtls_config).await.unwrap_or_else(|err| {
            panic!("Cannot listen DTLS on {addr}: {err}");
        });
        println!("CoAP-DTLS has launched from coaps://{addr}");
        Server::from_listeners(vec![Box::new(listener)])
    } else {
        warn!("COAP_MASTER_SECRET not set, CoAP runs without DTLS");
        let server = Server::new_udp(addr)
            .or_else(|err| {
                warn!("Cannot listen on {addr}: {err}, falling back to IPv4");
                addr = SocketAddr::from((COAP_FALLBACK_BIND_ADDRESS, COAP_PORT));
                Server::new_udp(addr)
            })
            .unwrap();
        println!("CoAP has launched from coap://{addr}");
        server
    };

    server.serve(router).await.unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_hosts(network: &str) -> Vec<IpAddr> {
        hosts(network.parse().unwrap()).take(2).collect()
    }

    #[test]
    fn hosts_skip_network_address() {
        assert_eq!(
            first_hosts("10.42.0.0/24"),
            [
                "10.42.0.1".parse::<IpAddr>().unwrap(),
                "10.42.0.2".parse().unwrap()
            ]
        );
        assert_eq!(
            first_hosts("fdfd:ca7d:2333::/64"),
            [
                "fdfd:ca7d:2333::1".parse::<IpAddr>().unwrap(),
                "fdfd:ca7d:2333::2".parse().unwrap()
            ]
        );
        assert_eq!(hosts("10.42.0.1/32".parse().unwrap()).count(), 0);
    }
}
