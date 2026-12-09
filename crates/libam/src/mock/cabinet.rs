//! The seed of the simulated healthy cabinet: registry values, computer name, mount directories and the English
//! resource set.

use crate::registry_keys::{MOUNT_KEY, OS_VERSION_KEY, STATIC_KEY};
use backend::mock::{SimRegistry, SimSystem};
use backend::{Fs, RegValue};

/// Resource folder of the simulated healthy cabinet, which a daemon configuration names as
/// `common.resource.resource_path`: an English error set with the system errors libam itself raises and an empty
/// warning set. A test that needs more errors rewrites `error.en.json`.
pub const SIMULATED_RESOURCE_PATH: &str = r"R:\res";

/// `error.en.json` of the simulated cabinet: the system errors of the compiled-in fallback table (`error.md` 7.1).
const SIMULATED_ERRORS: &str = r#"[
  {"number": 23, "sub": 0, "reset": "shutdown", "message": "Main board Malfunctioning", "tag": ""},
  {"number": 84, "sub": 0, "reset": "shutdown", "message": "Storage Device Malfunctioning", "tag": ""},
  {"number": 87, "sub": 0, "reset": "shutdown", "message": "Storage Device Malfunctioning", "tag": ""},
  {"number": 949, "sub": 0, "reset": "shutdown", "message": "Keychip Not Found", "tag": ""},
  {"number": 4103, "sub": 0, "reset": "shutdown", "message": "Unexpected Error Occurred", "tag": ""},
  {"number": 4104, "sub": 0, "reset": "shutdown", "message": "Unexpected Error Occurred", "tag": ""},
  {"number": 4105, "sub": 0, "reset": "shutdown", "message": "Unexpected Error Occurred", "tag": ""}
]"#;

/// The registry values, computer name, mount directories and English resource set of a working cabinet
/// (`core.md` B.4.4 and C.3, `platform.md` A.6 and D.3, `storage.md` 3.9, `error.md` 13).
pub(super) fn seed_healthy_registry(registry: &SimRegistry, system: &SimSystem) {
    registry.set(STATIC_KEY, "PlatformId", RegValue::Text("ABC1".into()));
    registry.set(STATIC_KEY, "CpuTempError", RegValue::Dword(90));
    registry.set(OS_VERSION_KEY, "OSVersion", RegValue::Text("6_1_7601".into()));
    registry.set(MOUNT_KEY, "AMFS", RegValue::Text(r"C:\amfs".into()));
    registry.set(MOUNT_KEY, "APPDATA", RegValue::Text(r"C:\appdata\".into()));
    system.state.borrow_mut().computer_name = Some("ABCD01234567890".into());
    // Classification uses the setup-validated driver snapshot; LAN/delivery query the independent raw store.
    registry.set(r"System\Sega\SystemProperty\keychip", "serverIpIpv4", RegValue::Binary(vec![192, 168, 0, 0]));
    registry.set(r"System\Sega\SystemProperty\keychip", "gameId", RegValue::Binary(b"SDAA".to_vec()));
    registry.set(r"System\Sega\SystemProperty\keychip", "keychipId", RegValue::Binary(b"A63E-01E12345678".to_vec()));
    registry.set(crate::registry_keys::MASTER_KEY, "AppLoaderCount", RegValue::Dword(1));
}

/// The folders and files of a working cabinet, created through `fs`: the AMFS and APPDATA mount folders and the
/// English error and warning sets of [`SIMULATED_RESOURCE_PATH`]. A failure leaves the directory or file
/// missing, which libam reports like a cabinet without it. A distro whose own [`Fs`] holds the cabinet's files
/// calls this on it.
pub fn seed_healthy_files(fs: &dyn Fs) {
    for dir in [r"C:\amfs", r"C:\appdata"] {
        let _ = fs.create_dir_all(&fs.map(dir));
    }
    let resources = fs.map(SIMULATED_RESOURCE_PATH);
    if fs.create_dir_all(&resources).is_ok() {
        let _ = fs.write(&resources.join("error.en.json"), SIMULATED_ERRORS.as_bytes());
        let _ = fs.write(&resources.join("warning.en.json"), b"[]");
    }
}
