use alloc::string::String;
use alloc::vec::Vec;
use diesel::{Insertable, Queryable, Selectable};
use serde::{Deserialize, Serialize};

#[derive(Queryable, Selectable, Serialize, Deserialize, PartialEq, Debug)]
#[diesel(table_name = crate::schema::iot_devices)]
pub struct IoTDevice {
    pub id: i32,
    pub name: String,
    pub ip: Vec<u8>,
    pub wg_ip: Vec<u8>,
    pub wg: Vec<u8>,
    pub reserved_id: Option<String>,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::iot_devices)]
pub struct NewIoTDevice {
    pub name: String,
    pub ip: Vec<u8>,
    pub wg_ip: Vec<u8>,
    pub wg: Vec<u8>,
    pub reserved_id: Option<String>,
}

#[derive(Queryable, Selectable, Insertable, Serialize, Deserialize, PartialEq, Debug)]
#[diesel(table_name = crate::schema::challenges)]
pub struct Challenge {
    pub id: i32,
    pub game_id: i32,
    pub num_iot_devices: i32,
}

#[derive(Queryable, Selectable, Insertable, Serialize, Deserialize, PartialEq, Debug)]
#[diesel(table_name = crate::schema::container)]
pub struct Container {
    pub id: String,
    pub challenge_id: i32,
    pub ip: String,
    pub port: i32,
    pub wg_ip: Vec<u8>,
    pub wg: Vec<u8>,
}
