//! The last known state of the program on each IoT device, for the container page.
//!
//! It's learned from uploading the program, from the devices' answers to `/connect`, and by asking
//! the reserved devices for `GET /vm/status` along with the reachability checks, which notices
//! crashes. Like the reachability, it's only kept in memory.

use serde::Serialize;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use types::VmStatus;

/// What is known about a device's program.
#[derive(Serialize, Clone, Debug)]
pub(crate) struct VmReport {
    /// Whether the program is fine, i.e. running, or there is none to run.
    pub ok: bool,
    pub message: String,
    /// Whether this is an upload error. The device then only knows its program is incomplete,
    /// so its later answers don't replace this more telling message.
    #[serde(skip)]
    upload_failed: bool,
}

static REPORTS: LazyLock<Mutex<HashMap<i32, VmReport>>> = LazyLock::new(Default::default);

/// The last report about a device's program, `None` if there is none yet.
pub(crate) fn vm_report(device_id: i32) -> Option<VmReport> {
    REPORTS.lock().unwrap().get(&device_id).cloned()
}

/// Records that uploading the program to a device failed.
pub(crate) fn upload_failed(device_id: i32, message: String) {
    error!("IoT device {device_id}: {message}");
    REPORTS.lock().unwrap().insert(
        device_id,
        VmReport {
            ok: false,
            message,
            upload_failed: true,
        },
    );
}

/// Records what a device answered about its program. `uploading` is set for the answer right
/// after an upload, which replaces an earlier upload error.
pub(crate) fn status(device_id: i32, status: VmStatus, uploading: bool) {
    let (ok, message) = describe(status);
    let mut reports = REPORTS.lock().unwrap();
    let previous = reports.get(&device_id);
    if !uploading && previous.is_some_and(|p| p.upload_failed) {
        return;
    }
    if previous.is_none_or(|p| p.message != message) {
        if ok {
            info!("IoT device {device_id}: {message}");
        } else {
            error!("IoT device {device_id}: {message}");
        }
    }
    reports.insert(
        device_id,
        VmReport {
            ok,
            message,
            upload_failed: false,
        },
    );
}

/// Forgets a device's program, e.g. when it's released.
pub(crate) fn forget(device_id: i32) {
    REPORTS.lock().unwrap().remove(&device_id);
}

fn describe(status: VmStatus) -> (bool, String) {
    match status {
        VmStatus::NoProgram => (true, "No program".into()),
        VmStatus::Incomplete(received) => (
            false,
            format!("Upload incomplete, received {received} bytes; not started"),
        ),
        VmStatus::Stopped => (false, "Program not started".into()),
        VmStatus::Running => (true, "Running".into()),
        VmStatus::StartFailed => (
            false,
            "Program failed to start (wrong interface or out of memory?), see the device's log"
                .into(),
        ),
        VmStatus::Crashed => (
            false,
            "Program crashed and was stopped, see the device's log".into(),
        ),
    }
}
