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
    pub reserved_id: Option<i32>,
}

#[derive(Insertable)]
#[diesel(table_name = crate::schema::iot_devices)]
pub struct NewIoTDevice {
    pub name: String,
    pub ip: Vec<u8>,
    pub wg_ip: Vec<u8>,
    pub wg: Vec<u8>,
    pub reserved_id: Option<i32>,
}

#[derive(Queryable, Selectable, Insertable, Serialize, Deserialize, PartialEq, Debug)]
#[diesel(table_name = crate::schema::challenges)]
struct Challenge {
    id: i32,
    game_id: i32,
}

#[derive(Queryable, Selectable, Insertable, Serialize, Deserialize, PartialEq, Debug)]
#[diesel(table_name = crate::schema::container)]
struct Container {
    id: i32,
    challenge_id: i32,
    ip: Vec<u8>,
    port: i32,
    wg_ip: Vec<u8>,
    wg: Vec<u8>,
}
