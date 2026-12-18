use crate::utils::ip_to_bytes;
use crate::web_server::login::Admin;
use crate::{DbPool, description, reachability};
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use diesel::{ExpressionMethods, OptionalExtension, QueryDsl, RunQueryDsl, insert_into};
use rocket::State;
use rocket::form::{self, Context, Contextual, Form};
use rocket::http::Status;
use rocket::response::{Flash, Redirect};
use rocket_dyn_templates::{Template, context};
use std::net::IpAddr;
use types::models::NewIoTDevice;
use types::schema::iot_devices;

#[derive(FromForm, Debug)]
pub(crate) struct IoTDeviceForm {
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

fn render(form: &Context) -> Template {
    Template::render("add-device", context! { form: form })
}

#[get("/add-device")]
pub(crate) fn page(_admin: Admin, _db: &State<DbPool>) -> Template {
    render(&Context::default())
}

#[post("/add-device", data = "<form>")]
pub(crate) fn submit(
    _admin: Admin,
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

    match insert_into(iot_devices::table)
        .values(device)
        .returning(iot_devices::all_columns)
        .get_result::<types::models::IoTDevice>(&mut conn)
    {
        Ok(saved) => {
            let pool = db.inner().clone();
            tokio::task::spawn(async move {
                reachability::check_one(&saved).await;
                description::update_all(&pool).await;
            });
            Ok(Redirect::to(uri!(crate::web_server::index::page)))
        }
        Err(e) => {
            error!("Unable to save IoT device: {e}");
            form.context.push_error(form::Error::validation(format!(
                "Unable to save device: {e}"
            )));
            Err((Status::InternalServerError, render(&form.context)))
        }
    }
}

/// Removes a device. Devices reserved by a running container can't be removed, as their tunnel and
/// relay are in use; they're free again once the container stops.
#[post("/device/<device_id>/delete")]
pub(crate) fn delete(_admin: Admin, device_id: i32, db: &State<DbPool>) -> Flash<Redirect> {
    let redirect = Redirect::to(uri!(crate::web_server::index::page));
    let mut conn = db
        .get()
        .expect("Failed to get database connection from pool");

    let deleted = diesel::delete(
        iot_devices::table
            .find(device_id)
            .filter(iot_devices::reserved_id.is_null()),
    )
    .execute(&mut conn);
    match deleted {
        Ok(1) => {
            let pool = db.inner().clone();
            tokio::task::spawn(async move { description::update_all(&pool).await });
            Flash::success(redirect, "Device removed.")
        }
        Ok(_) => {
            // Nothing deleted: tell whether the device is reserved or gone.
            let reserved = iot_devices::table
                .find(device_id)
                .select(iot_devices::reserved_id)
                .first::<Option<String>>(&mut conn)
                .optional();
            match reserved {
                Ok(Some(Some(container))) => Flash::error(
                    redirect,
                    format!(
                        "The device is in use by container {container}, remove it once that has stopped."
                    ),
                ),
                Ok(_) => Flash::error(redirect, "Device not found."),
                Err(e) => Flash::error(redirect, format!("Unable to remove device: {e}")),
            }
        }
        Err(e) => {
            error!("Unable to remove IoT device {device_id}: {e}");
            Flash::error(redirect, format!("Unable to remove device: {e}"))
        }
    }
}
