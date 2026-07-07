use crate::DbPool;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use diesel::{RunQueryDsl, insert_into};
use rocket::State;
use rocket::form::Form;
use std::net::IpAddr;
use types::models::IoTDevice;
use types::schema::iot_devices::dsl::iot_devices;

#[derive(FromForm, Debug)]
struct IoTDeviceForm {
    name: String,
    ip: IpAddr,
    wg_ip: IpAddr,
    wg: String,
}

impl From<IoTDeviceForm> for IoTDevice {
    fn from(form: IoTDeviceForm) -> Self {
        let IoTDeviceForm {
            name,
            ip,
            wg_ip,
            wg,
        } = form;

        Self {
            id: -1,
            name,
            ip: ip_to_bytes(ip),
            wg_ip: ip_to_bytes(wg_ip),
            wg: BASE64_STANDARD.decode(wg.as_bytes()).unwrap(),
            reserved_id: None,
        }
    }
}

fn ip_to_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ipv4) => ipv4.octets().to_vec(),
        IpAddr::V6(ipv6) => ipv6.octets().to_vec(),
    }
}

#[post("/add-device", data = "<device>")]
pub(crate) fn new(db: &State<DbPool>, device: Form<IoTDeviceForm>) {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let device: IoTDevice = device.into_inner().into();

    insert_into(iot_devices)
        .values(device)
        .execute(&mut conn)
        .unwrap();
}
