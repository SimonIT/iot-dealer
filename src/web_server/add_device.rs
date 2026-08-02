use crate::DbPool;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use diesel::{RunQueryDsl, insert_into};
use rocket::State;
use rocket::form::Form;
use rocket_dyn_templates::{Template, context};
use std::net::IpAddr;
use types::models::NewIoTDevice;
use types::schema::iot_devices::dsl::iot_devices;

#[derive(FromForm, Debug)]
struct IoTDeviceForm {
    name: String,
    ip: IpAddr,
    wg: String,
}

impl From<IoTDeviceForm> for NewIoTDevice {
    fn from(form: IoTDeviceForm) -> Self {
        let IoTDeviceForm { name, ip, wg } = form;

        Self {
            name,
            ip: ip_to_bytes(ip),
            wg: BASE64_STANDARD.decode(wg.as_bytes()).unwrap(),
        }
    }
}

fn ip_to_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ipv4) => ipv4.octets().to_vec(),
        IpAddr::V6(ipv6) => ipv6.octets().to_vec(),
    }
}

#[get("/add-device")]
pub(crate) fn page(db: &State<DbPool>) -> Template {
    Template::render("add-device", context! {})
}

#[post("/add-device", data = "<device>")]
pub(crate) fn submit(db: &State<DbPool>, device: Form<IoTDeviceForm>) {
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let device: NewIoTDevice = device.into_inner().into();

    insert_into(iot_devices)
        .values(device)
        .execute(&mut conn)
        .unwrap();
}
