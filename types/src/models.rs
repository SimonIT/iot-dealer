use alloc::string::String;
use alloc::vec::Vec;
use diesel::{Insertable, Queryable, Selectable};
use rocket::FromForm;
use serde::{Deserialize, Serialize};

#[derive(Queryable, Selectable, Serialize, Deserialize, PartialEq, Debug, Clone)]
#[diesel(table_name = crate::schema::iot_devices)]
pub struct IoTDevice {
    pub id: i32,
    pub name: String,
    pub ip: Vec<u8>,
    pub wg_ip: Option<Vec<u8>>,
    pub wg: Vec<u8>,
    pub reserved_id: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::iot_devices)]
pub struct NewIoTDevice {
    pub name: String,
    pub ip: Vec<u8>,
    pub wg: Vec<u8>,
}

#[derive(Queryable, Selectable, Insertable, Serialize, Deserialize, PartialEq, Debug, FromForm)]
#[diesel(table_name = crate::schema::challenges)]
pub struct Challenge {
    pub id: i32,
    #[field(default = 0)]
    pub game_id: i32,
    #[field(validate = range(1..))]
    pub num_iot_devices: i32,
}

#[derive(Queryable, Selectable, Insertable, Serialize, Deserialize, PartialEq, Debug)]
#[diesel(table_name = crate::schema::containers)]
pub struct Container {
    pub id: String,
    pub challenge_id: i32,
    pub ip: String,
    pub port: i32,
    pub wg_ip: Vec<u8>,
    pub wg: Vec<u8>,
    /// Unix timestamp in milliseconds.
    pub started_at: i64,
    /// Unix timestamp in milliseconds, set once the container disappears from GZ::CTF.
    pub stopped_at: Option<i64>,
    pub team_id: i32,
    pub team_name: String,
}
