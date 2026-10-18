use crate::DbPool;
use crate::utils::get_container_by_id;
use coap::router::response::{IntoResponse, Response, StatusCode};
use coap::{
    Server, UdpCoAPClient,
    router::{
        Router,
        extract::{Cbor, State},
        post,
    },
};
use diesel::RunQueryDsl;
use diesel::dsl::insert_into;
use diesel::prelude::*;
use ip_network::{IpNetworkError, Ipv4Network};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use types::models::{Challenge, Container, IoTDevice};
use types::schema::challenges;
use types::schema::containers::dsl::containers;
use types::schema::iot_devices;
use types::schema::iot_devices::dsl::iot_devices as iot_devices_dsl;
use types::schema::iot_devices::{id, reserved_id};
use types::{ContainerUpRequest, ContainerUpResponse, IoTDeviceConnection};

const WG_NETWORK: Result<Ipv4Network, IpNetworkError> =
    Ipv4Network::new(Ipv4Addr::new(10, 42, 0, 0), 24);

pub(crate) const COAP_PORT: u16 = 5683;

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

    let hosts = WG_NETWORK.unwrap().hosts().collect::<Vec<_>>();

    let (&[me], remaining) = hosts.split_at(1) else {
        todo!("Not enough hosts in network");
    };

    info!("Container IP: {me}");

    let container_ip = gz_container.ip.unwrap();
    let container_port = gz_container.port.unwrap();

    // Resolve container ip and port from domain and port
    let container_host = format!("{}:{}", container_ip, container_port);
    let address = container_host.to_socket_addrs().unwrap().next().unwrap();

    let mut connection = pool
        .get()
        .expect("Failed to get database connection from pool");

    let challenge_id = gz_container.challenge.as_ref().unwrap().id.unwrap();

    let started_at = gz_container.started_at.unwrap();

    let team = gz_container.team.unwrap();
    let (team_id, team_name) = (team.id.unwrap(), team.name.unwrap());

    match insert_into(containers)
        .values(Container {
            id: container_up_request.container_id.clone(),
            challenge_id,
            ip: container_ip,
            port: container_port,
            wg_ip: me.octets().to_vec(),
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
                wg_ip: IpAddr::from(WG_NETWORK.unwrap().hosts().next().unwrap()),
                endpoint: container_host,
            })
            .into_response();
        }
    };

    let mut devices = match iot_devices::table
        .filter(iot_devices::reserved_id.is_null())
        .limit(challenge.num_iot_devices as i64)
        .load::<IoTDevice>(&mut connection)
    {
        Ok(dev) => {
            if dev.len() < challenge.num_iot_devices as usize {
                debug!("Not enough devices: {}", dev.len());
                return Response::new()
                    .set_status_code(StatusCode::ServiceUnavailable)
                    .set_payload(b"Not enough devices".to_vec());
            }
            dev
        }
        Err(err) => {
            println!("Error loading devices: {err}");
            vec![]
        }
    };

    let device_ids: Vec<i32> = devices.iter().map(|device| device.id).collect();

    let (iot_ips, participant_ips) = remaining.split_at(challenge.num_iot_devices as usize);

    debug!("IoT IPs: {:?}", iot_ips);

    devices = diesel::update(iot_devices_dsl)
        .filter(id.eq_any(&device_ids))
        .set(reserved_id.eq(&container_up_request.container_id))
        .get_results(&mut connection)
        .expect("TODO: panic message");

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

            let url = format!("coap://{}:{}/connect", ip, COAP_PORT);

            let c = IoTDeviceConnection {
                wg_public_key: container_up_request.wg,
                wg_ip: IpAddr::from(iot_ip),
                wg_port: 51820,
                endpoint: address,
            };

            let data = minicbor::to_vec(c).unwrap();

            tokio::task::spawn(async move {
                let response = UdpCoAPClient::post(&url, data).await;
                if let Err(err) = response {
                    error!("Error connecting to device: {:?}", err);
                }
            });

            device.wg_ip = Some(iot_ip.octets().to_vec());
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
    Cbor(ContainerUpResponse {
        iot_devices: new_devices,
        wg_ip: IpAddr::from(me),
        endpoint: container_host,
    })
    .into_response()
}

pub(crate) async fn coap_main(pool: DbPool) -> () {
    let addr = "0.0.0.0:5683";

    let router = Router::from_state(pool).route("/challenge_up", post(challenge_up));

    let server = Server::new_udp(addr).unwrap();
    println!("Coap has launched from coap://{addr}");

    server.serve(router).await.unwrap()
}
