use data_encoding_macro::base64;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use types::IoTDeviceConnection;

#[test]
fn test_serialization() {
    let c = IoTDeviceConnection {
        wg_public_key: base64!("Z32e+QRjJ0Nz5ZgsbMPOGJGieWnX/Zw9O4Ic1oLsoT4="),
        wg_ip: IpAddr::V4(Ipv4Addr::new(10, 42, 0, 2)),
        wg_port: 51820,
        endpoint: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 188, 29)), 80),
    };

    let data = minicbor::to_vec(c).unwrap();

    let hex: String = data
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(" ");

    println!("{}", hex);
}
