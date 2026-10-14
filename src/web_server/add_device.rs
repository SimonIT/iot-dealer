use crate::DbPool;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use diesel::{RunQueryDsl, insert_into};
use rocket::State;
use rocket::form::{self, Context, Contextual, Form};
use rocket::http::Status;
use rocket::response::Redirect;
use rocket_dyn_templates::{Template, context};
use std::net::IpAddr;
use types::models::NewIoTDevice;
use types::schema::iot_devices::dsl::iot_devices;

#[derive(FromForm, Debug)]
struct IoTDeviceForm {
    #[field(validate = len(1..))]
    name: String,
    ip: IpAddr,
    #[field(validate = wireguard_key())]
    wg: String,
}

fn wireguard_key<'v>(key: &str) -> form::Result<'v, ()> {
    match BASE64_STANDARD.decode(key.as_bytes()) {
        Ok(bytes) if bytes.len() == 32 => Ok(()),
        _ => Err(form::Error::validation("must be a base64 encoded WireGuard public key").into()),
    }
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

fn render(form: &Context) -> Template {
    Template::render("add-device", context! { form: form })
}

#[get("/add-device")]
pub(crate) fn page(db: &State<DbPool>) -> Template {
    render(&Context::default())
}

#[post("/add-device", data = "<form>")]
pub(crate) fn submit(
    db: &State<DbPool>,
    mut form: Form<Contextual<'_, IoTDeviceForm>>,
) -> Result<Redirect, (Status, Template)> {
    let Some(device) = form.value.take() else {
        return Err((form.context.status(), render(&form.context)));
    };

    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");
    let device: NewIoTDevice = device.into();

    match insert_into(iot_devices).values(device).execute(&mut conn) {
        Ok(_) => Ok(Redirect::to(uri!(crate::web_server::index::page))),
        Err(e) => {
            error!("Unable to save IoT device: {e}");
            form.context.push_error(form::Error::validation(format!(
                "Unable to save device: {e}"
            )));
            Err((Status::InternalServerError, render(&form.context)))
        }
    }
}
