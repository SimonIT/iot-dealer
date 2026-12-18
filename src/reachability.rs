//! Checks periodically whether the IoT devices are switched on and reachable.
//!
//! Every [`struct@CHECK_INTERVAL`], each device is checked. A device connected to a container sends
//! a WireGuard keepalive through the relay at least every 25 s, so one that the relay heard from within
//! [`RELAY_SILENCE`] is up. The others are sent a CoAP `GET /.well-known/core`, and any response,
//! even an error, means the device is up. The results are only kept in memory, so the devices are
//! unknown until the first check after a start.

use crate::DbPool;
use crate::coap_server::device_url;
use crate::relay::{RELAYS, RelayId};
use crate::utils::bytes_to_ip;
use crate::vm_status::{self, VmReport};
use coap::UdpCoAPClient;
use diesel::RunQueryDsl;
use serde::Serialize;
use std::collections::HashMap;
use std::env;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::task::JoinSet;
use types::models::IoTDevice;
use types::VmStatus;
use types::schema::iot_devices;

/// How often the devices are checked, every 30 s unless overridden by `REACHABILITY_INTERVAL`
/// in seconds.
static CHECK_INTERVAL: LazyLock<Duration> =
    LazyLock::new(|| seconds_from_env("REACHABILITY_INTERVAL", 30));
/// How long a device has to answer, 5 s unless overridden by `REACHABILITY_TIMEOUT` in seconds.
static CHECK_TIMEOUT: LazyLock<Duration> =
    LazyLock::new(|| seconds_from_env("REACHABILITY_TIMEOUT", 5));

/// How long a relayed device may be silent before it is asked by CoAP. More than twice the
/// devices' WireGuard keepalive interval of 25 s, so a lost keepalive doesn't trigger a check.
const RELAY_SILENCE: Duration = Duration::from_secs(60);

fn seconds_from_env(name: &str, default: u64) -> Duration {
    let seconds = match env::var(name) {
        Ok(value) => match value.trim().parse() {
            Ok(seconds) if seconds > 0 => seconds,
            _ => panic!("{name} must be a positive number of seconds, not {value:?}"),
        },
        Err(_) => default,
    };
    Duration::from_secs(seconds)
}

/// The last check of a device.
#[derive(Serialize, Clone, Copy, Debug)]
pub(crate) struct Reachability {
    pub reachable: bool,
    /// Unix timestamp in milliseconds of the last check.
    pub checked_at: i64,
    /// Unix timestamp in milliseconds of the last answer, if the device answered since the start.
    pub last_seen: Option<i64>,
}

static REACHABILITY: LazyLock<Mutex<HashMap<i32, Reachability>>> = LazyLock::new(Default::default);

/// The last check of a device, `None` if it was not checked yet.
pub(crate) fn reachability(device_id: i32) -> Option<Reachability> {
    REACHABILITY.lock().unwrap().get(&device_id).copied()
}

/// A device together with its last check and what is known about its program, for the
/// templates.
#[derive(Serialize)]
pub(crate) struct DeviceView {
    #[serde(flatten)]
    pub device: IoTDevice,
    pub reachability: Option<Reachability>,
    pub vm: Option<VmReport>,
}

pub(crate) fn with_reachability(devices: Vec<IoTDevice>) -> Vec<DeviceView> {
    devices
        .into_iter()
        .map(|device| DeviceView {
            reachability: reachability(device.id),
            vm: vm_status::vm_report(device.id),
            device,
        })
        .collect()
}

fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("System time before Unix epoch")
        .as_millis() as i64
}

async fn check_all(pool: &DbPool) {
    let devices = {
        let mut connection = match pool.get() {
            Ok(connection) => connection,
            Err(e) => {
                error!("Failed to get database connection from pool: {e}");
                return;
            }
        };
        match iot_devices::table.load::<IoTDevice>(&mut connection) {
            Ok(devices) => devices,
            Err(e) => {
                error!("Failed to load IoT devices: {e}");
                return;
            }
        }
    };

    info!("Checking reachability of {} device(s)", devices.len());

    // When each device was last seen, `None` if it doesn't answer.
    let mut results = HashMap::new();
    let mut checks = JoinSet::new();
    let hard_timeout = *CHECK_TIMEOUT + Duration::from_secs(5);
    for device in &devices {
        let id = device.id;
        if let Some(seen) = RELAYS.last_seen(RelayId::Device(id))
            && seen.elapsed() < RELAY_SILENCE
        {
            results.insert(id, Some(seen));
            continue;
        }
        let Some(ip) = bytes_to_ip(&device.ip) else {
            warn!("Device {id}: unparseable IP ({} bytes), skipping", device.ip.len());
            continue;
        };
        let url = device_url(ip, ".well-known/core");
        checks.spawn(async move {
            match tokio::time::timeout(
                hard_timeout,
                UdpCoAPClient::get_with_timeout(&url, *CHECK_TIMEOUT),
            )
            .await
            {
                Ok(result) => (id, result.is_ok().then(Instant::now)),
                Err(_) => {
                    warn!("Device {id}: CoAP check hung past hard timeout");
                    (id, None)
                }
            }
        });
    }
    while let Some(result) = checks.join_next().await {
        if let Ok((id, seen)) = result {
            results.insert(id, seen);
        }
    }

    // Asks the reserved devices how their program is doing, which notices crashes.
    let mut statuses = JoinSet::new();
    for device in devices.iter().filter(|device| device.reserved_id.is_some()) {
        let (id, Some(ip)) = (device.id, bytes_to_ip(&device.ip)) else {
            continue;
        };
        let url = device_url(ip, "vm/status");
        statuses.spawn(async move {
            let response = tokio::time::timeout(
                hard_timeout,
                UdpCoAPClient::get_with_timeout(&url, *CHECK_TIMEOUT),
            )
            .await
            .ok()?
            .ok()?;
            let status = minicbor::decode::<VmStatus>(&response.message.payload).ok()?;
            Some((id, status))
        });
    }
    while let Some(result) = statuses.join_next().await {
        if let Ok(Some((id, status))) = result {
            vm_status::status(id, status, false);
        }
    }

    let (now, now_instant) = (now_millis(), Instant::now());
    let mut reachability = REACHABILITY.lock().unwrap();
    // Forgets deleted devices.
    reachability.retain(|id, _| results.contains_key(id));
    for (id, seen) in results {
        let reachable = seen.is_some();
        let previous = reachability.get(&id).copied();
        if previous.map(|p| p.reachable) != Some(reachable) {
            info!(
                "IoT device {id} is {}",
                if reachable {
                    "reachable"
                } else {
                    "unreachable"
                }
            );
        }
        reachability.insert(
            id,
            Reachability {
                reachable,
                checked_at: now,
                last_seen: match seen {
                    Some(seen) => Some(now - now_instant.duration_since(seen).as_millis() as i64),
                    None => previous.and_then(|p| p.last_seen),
                },
            },
        );
    }
    debug!(
        "Reachability map: {:?}",
        reachability
            .iter()
            .map(|(id, r)| format!("{id}:{}", if r.reachable { "online" } else { "offline" }))
            .collect::<Vec<_>>()
    );
}

/// Checks a single device right now instead of waiting for the next cycle.
pub(crate) async fn check_one(device: &IoTDevice) {
    let id = device.id;
    let seen = if let Some(seen) = RELAYS.last_seen(RelayId::Device(id))
        && seen.elapsed() < RELAY_SILENCE
    {
        Some(seen)
    } else if let Some(ip) = bytes_to_ip(&device.ip) {
        let url = device_url(ip, ".well-known/core");
        UdpCoAPClient::get_with_timeout(&url, *CHECK_TIMEOUT)
            .await
            .is_ok()
            .then(Instant::now)
    } else {
        return;
    };

    let reachable = seen.is_some();
    let (now, now_instant) = (now_millis(), Instant::now());
    let mut map = REACHABILITY.lock().unwrap();
    let previous = map.get(&id).copied();
    if previous.map(|p| p.reachable) != Some(reachable) {
        info!(
            "IoT device {id} is {}",
            if reachable { "reachable" } else { "unreachable" }
        );
    }
    map.insert(
        id,
        Reachability {
            reachable,
            checked_at: now,
            last_seen: match seen {
                Some(seen) => Some(now - now_instant.duration_since(seen).as_millis() as i64),
                None => previous.and_then(|p| p.last_seen),
            },
        },
    );
}

pub(crate) async fn reachability_check(pool: DbPool) {
    // Reads the settings before spawning, so invalid ones stop the dealer instead of the checks.
    let (check_interval, _) = (*CHECK_INTERVAL, *CHECK_TIMEOUT);
    tokio::task::spawn(async move {
        let mut interval = tokio::time::interval(check_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            check_all(&pool).await;
            crate::description::update_all(&pool).await;
        }
    });
}
