use crate::DbPool;
use coap::{
    Server, UdpCoAPClient,
    router::{
        Router,
        extract::{Cbor, State},
        post,
    },
};
use diesel::RunQueryDsl;
use diesel::prelude::*;
use ip_network::{IpNetworkError, Ipv4Network};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use types::models::IoTDevice;
use types::schema::iot_devices;
use types::schema::iot_devices::dsl::iot_devices as iot_devices_dsl;
use types::schema::iot_devices::{id, reserved_id};
use types::{ContainerUpRequest, ContainerUpResponse, IoTDeviceConnection};

const WG_NETWORK: Result<Ipv4Network, IpNetworkError> =
    Ipv4Network::new(Ipv4Addr::new(10, 42, 0, 0), 24);

async fn challenge_up(
    Cbor(challenge): Cbor<ContainerUpRequest>,
    State(pool): State<DbPool>,
) -> Cbor<ContainerUpResponse> {
    let mut connection = pool
        .get()
        .expect("Failed to get database connection from pool");

    let devices = match iot_devices::table
        .filter(iot_devices::reserved_id.is_null())
        .limit(challenge.iot_device_number as i64)
        .load::<IoTDevice>(&mut connection)
    {
        Ok(dev) => {
            if dev.len() < challenge.iot_device_number {
                println!("Not enough devices: {}", dev.len());
            }
            dev
        }
        Err(err) => {
            println!("Error loading devices: {err}");
            vec![]
        }
    };

    let device_ids: Vec<i32> = devices.iter().map(|device| device.id).collect();

    let hosts = WG_NETWORK.unwrap().hosts().collect::<Vec<_>>();

    let (&[me], remaining) = hosts.split_at(1) else {
        todo!("Not enough hosts in network");
    };

    println!("My IP: {me}");

    let (iot_ips, participant_ips) = remaining.split_at(challenge.iot_device_number);

    println!("IoT IPs: {:?}", iot_ips);
    println!("Participant IPs: {:?}", participant_ips);

    diesel::update(iot_devices_dsl)
        .filter(id.eq_any(device_ids))
        .set(reserved_id.eq(challenge.container_id))
        .execute(&mut connection)
        .expect("TODO: panic message");

    // TODO assign iot devices to challenge instance

    // TODO assign wg ip addresses

    // TODO set wireguard key and socket to iot device

    for n in 0..challenge.iot_device_number {
        let device = &devices[n];
        let iot_ip = iot_ips[n];
        println!("Device: {:?}", device);

        let ip = if device.ip.len() == 4 {
            IpAddr::V4(Ipv4Addr::from_octets(
                device.ip.as_slice().try_into().unwrap(),
            ))
        } else if device.ip.len() == 16 {
            IpAddr::V6(Ipv6Addr::from_octets(
                device.ip.as_slice().try_into().unwrap(),
            ))
        } else {
            println!(
                "Invalid IP length for device {}: {:?}",
                device.id, device.ip
            );
            continue;
        };

        let url = format!("coap://{}:5683/connect", ip);

        let c = IoTDeviceConnection {
            wg_public_key: challenge.wg,
            wg_ip: IpAddr::from(iot_ip),
            endpoint_ip: IpAddr::V4(Ipv4Addr::from([192, 168, 188, 53])),
            endpoint_port: 51820,
        };

        let data = minicbor::to_vec(c).unwrap();

        tokio::task::spawn(async move {
            let response = UdpCoAPClient::post(&url, data).await;
            if let Err(err) = response {
                println!("Error connecting to device: {:?}", err);
            }
        });
    }

    // TODO return iot devices

    Cbor(ContainerUpResponse {
        iot_devices: devices,
        wg_ip: IpAddr::from(me),
    })
}

pub(crate) async fn coap_main(pool: DbPool) -> () {
    let addr = "0.0.0.0:5683";

    let router = Router::from_state(pool).route("/challenge_up", post(challenge_up));

    let server = Server::new_udp(addr).unwrap();
    println!("Coap has launched from coap://{addr}");

    server.serve(router).await.unwrap()
}
