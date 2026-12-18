use data_encoding_macro::base64;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::{env, fs};
use types::{IoTDeviceConnection, VmStatus};

const ENDPOINT: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 188, 29)), 80);
const WG_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2));

#[test]
fn test_serialization() {
    let c = IoTDeviceConnection {
        wg_public_key: base64!("Z32e+QRjJ0Nz5ZgsbMPOGJGieWnX/Zw9O4Ic1oLsoT4="),
        wg_ip: WG_IP,
        wg_port: 51820,
        endpoint: ENDPOINT,
        devices: vec![WG_IP],
    };

    let data = minicbor::to_vec(c).unwrap();

    let hex: String = data
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ");

    println!("{}", hex);
}

#[test]
fn round_trips_ipv6_connection() {
    let c = IoTDeviceConnection {
        wg_public_key: [7; 32],
        wg_ip: IpAddr::V6(Ipv6Addr::new(0xfdfd, 0xca7d, 0x2333, 0, 0, 0, 0, 2)),
        wg_port: 51820,
        endpoint: SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            80,
        ),
        devices: vec![
            IpAddr::V6(Ipv6Addr::new(0xfdfd, 0xca7d, 0x2333, 0, 0, 0, 0, 2)),
            IpAddr::V6(Ipv6Addr::new(0xfdfd, 0xca7d, 0x2333, 0, 0, 0, 0, 3)),
        ],
    };
    let decoded: IoTDeviceConnection = minicbor::decode(&minicbor::to_vec(&c).unwrap()).unwrap();
    assert_eq!(decoded.wg_ip, c.wg_ip);
    assert_eq!(decoded.endpoint, c.endpoint);
    assert_eq!(decoded.devices, c.devices);
}

/// Prints `aiocoap-client` commands to upload the example capsule (built with
/// `capsules/build.sh capsules/example`) to `/vm` and connect, for testing a device by hand.
/// aiocoap does the block-wise transfer of the program by itself.
///
/// Set `DEVICE_IP` to the device's address to get commands ready to run.
#[test]
fn aiocoap_commands() {
    let c = IoTDeviceConnection {
        wg_public_key: base64!("Z32e+QRjJ0Nz5ZgsbMPOGJGieWnX/Zw9O4Ic1oLsoT4="),
        wg_ip: WG_IP,
        wg_port: 51820,
        endpoint: ENDPOINT,
        devices: vec![WG_IP],
    };

    let connect = Path::new(env!("CARGO_TARGET_TMPDIR")).join("connect.cbor");
    fs::write(&connect, minicbor::to_vec(c).unwrap()).unwrap();

    let program = Path::new(env!("CARGO_MANIFEST_DIR")).join("../capsules/example/example.cwasm");
    let program = program.canonicalize().unwrap_or(program);

    let device_ip = env::var("DEVICE_IP").unwrap_or_else(|_| "<device-ip>".into());

    // szx 6: 1024-byte blocks, which fit the device's 1152-byte CoAP buffer
    println!(
        "aiocoap-client -m PUT --payload-initial-szx 6 --payload @{} coap://{device_ip}/vm",
        program.display()
    );
    println!(
        "aiocoap-client -m POST --content-format application/cbor --payload @{} coap://{device_ip}/connect",
        connect.display()
    );
}

#[test]
fn round_trips_vm_status() {
    for status in [
        VmStatus::NoProgram,
        VmStatus::Incomplete(4096),
        VmStatus::Stopped,
        VmStatus::Running,
        VmStatus::StartFailed,
        VmStatus::Crashed,
    ] {
        let decoded: VmStatus = minicbor::decode(&minicbor::to_vec(status).unwrap()).unwrap();
        assert_eq!(decoded, status);
    }
}
