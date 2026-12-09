//! Read-only System, LAN install and installed application-image views (`spec/client/services.md` §9).
//!
//! The option mount-path operation is UTF-16 concatenation with the target's Windows separator rules, not a
//! host-platform filesystem operation. All other values come directly from received, schema-checked blocks.

use amdaemon_proto::schema::app_image::OptionImageInfoRef;
use amdaemon_proto::schema::system_info::ServerSystemInfoRef;
use widestring::{U16CStr, U16Str, U16String};

use crate::received::received;
use crate::{Client, DateTime, Error, Version};

pub use amdaemon_proto::schema::system_info::{Resolution, SerialIdRef as SerialId};

/// Checked received SystemInfo record.
pub type SystemInfo<'a> = ServerSystemInfoRef<'a>;

/// Read-only system facade; no device probing or requests take place on the game side.
#[derive(Debug, Clone, Copy)]
pub struct System<'a> {
    client: &'a Client,
}
impl System<'_> {
    /// Complete checked received system-info view.
    pub fn info(&self) -> SystemInfo<'_> {
        received!(self.client.server(), system_info)
    }
    /// Both standard and short board serials.
    pub fn board_id(&self) -> SerialId<'_> {
        self.info().board_id()
    }
    /// Region code; direct-read inference from DLL `System_getRegionCode`.
    pub fn region_code(&self) -> u32 {
        self.info().region_code()
    }
    /// Both standard and short keychip serials.
    pub fn keychip_id(&self) -> SerialId<'_> {
        self.info().keychip_id()
    }
    /// Zero-extended model byte.
    pub fn model_type(&self) -> u32 {
        u32::from(self.info().model_type())
    }
    /// Published game id.
    pub fn game_id(&self) -> &U16CStr {
        self.info().game_id()
    }
    /// Raw develop byte, deliberately not normalized to bool (`0x55FE10`).
    pub fn is_develop(&self) -> u8 {
        self.info().develop()
    }
    /// Monitor resolution (index <2). Returning-hook fallback: zero resolution.
    pub fn resolution(&self, monitor: u32) -> Resolution {
        crate::error::or(self.try_resolution(monitor), Resolution::default())
    }

    pub fn try_resolution(&self, monitor: u32) -> Result<Resolution, Error> {
        self.info()
            .resolutions()
            .get(monitor as usize)
            .map(|value| value.copy_into())
            .ok_or_else(|| Error::logic("monitor index is out of range"))
    }
    /// Monitor connectivity (index <2). Returning-hook fallback: false.
    pub fn is_monitor_connected(&self, monitor: u32) -> bool {
        crate::error::or(self.try_is_monitor_connected(monitor), false)
    }

    pub fn try_is_monitor_connected(&self, monitor: u32) -> Result<bool, Error> {
        self.info().output_status().get(monitor as usize).ok_or_else(|| Error::logic("monitor index is out of range"))
    }
    /// Application root; direct-read inference from DLL `System_getAppRootPath`.
    pub fn app_root_path(&self) -> &U16CStr {
        self.info().app_root_path()
    }
    /// RAM-disk path; direct received-field convenience (standalone 2024 VA unresolved).
    pub fn ram_disk_path(&self) -> &U16CStr {
        self.info().ram_disk_path()
    }
}

/// Read-only LAN-install mode and exit request. Names are matched to the DLL exports; field semantics are 2024.
#[derive(Debug, Clone, Copy)]
pub struct LanInstall<'a> {
    client: &'a Client,
}
impl LanInstall<'_> {
    /// Either client or server mode.
    pub fn is_available(&self) -> bool {
        self.is_client() || self.is_server()
    }
    /// Client mode (target `0x10096F0`).
    pub fn is_client(&self) -> bool {
        received!(self.client.server(), lan_install).client()
    }
    /// Server mode (target `0x1009700`).
    pub fn is_server(&self) -> bool {
        received!(self.client.server(), lan_install).server()
    }
    /// Client mode and exit-needed flag; server mode alone never requests exit here.
    pub fn is_exit_needed(&self) -> bool {
        let data = received!(self.client.server(), lan_install);
        data.client() && data.exit_needed()
    }
    /// Published count in either mode, UINT32_MAX otherwise.
    pub fn server_count(&self) -> u32 {
        if self.is_available() { received!(self.client.server(), lan_install).server_count() as u32 } else { u32::MAX }
    }
}

/// Installed option-image metadata; there is no extra version field.
#[derive(Debug, Clone, Copy)]
pub struct OptionImageInfo<'a> {
    data: OptionImageInfoRef<'a>,
}
impl OptionImageInfo<'_> {
    /// Image creation time.
    pub fn creation_time(&self) -> DateTime {
        DateTime::from_micros(self.data.creation_time() as u64)
    }
    /// Four-unit name, borrowed from ServerData.
    pub fn name(&self) -> &U16CStr {
        self.data.name()
    }
}

/// Installed application and option images.
#[derive(Debug, Clone, Copy)]
pub struct AppImage<'a> {
    client: &'a Client,
}
impl AppImage<'_> {
    /// Current packed version.
    pub fn current_version(&self) -> Version {
        Version::from_raw(received!(self.client.server(), app_image).current_version())
    }
    /// Current creation time.
    pub fn creation_time(&self) -> DateTime {
        DateTime::from_micros(received!(self.client.server(), app_image).creation_time() as u64)
    }
    /// Raw published option count, not clamped to storage capacity.
    pub fn option_count(&self) -> u32 {
        received!(self.client.server(), app_image).option_count()
    }
    /// Option record. The original checks only index < published count; returning-hook fallback: default record.
    /// An impossible published index beyond physical wire storage is also rejected instead of reading past it.
    pub fn option_info(&self, index: u32) -> OptionImageInfo<'_> {
        crate::error::or(
            self.try_option_info(index),
            OptionImageInfo {
                data: amdaemon_proto::schema::app_image::OptionImageInfo::access_prefix(crate::zero::block())
                    .expect("zero block")
                    .0,
            },
        )
    }

    pub fn try_option_info(&self, index: u32) -> Result<OptionImageInfo<'_>, Error> {
        let data = received!(self.client.server(), app_image);
        if index >= data.option_count() {
            return Err(Error::logic("option image index is out of range"));
        }
        data.option_infos()
            .get(index as usize)
            .map(|data| OptionImageInfo { data })
            .ok_or_else(|| Error::logic("option image index exceeds wire storage"))
    }
    /// First exact, case-sensitive UTF-16 name match; null name is silently absent.
    pub fn find_option_info(&self, name: Option<&U16Str>) -> Option<OptionImageInfo<'_>> {
        let name = crate::payload::until_nul(name?);
        let data = received!(self.client.server(), app_image);
        data.option_infos()
            .iter()
            .take(data.option_count() as usize)
            .find(|item| item.name().as_slice() == name.as_slice())
            .map(|data| OptionImageInfo { data })
    }
    /// Whether a named option exists; inferred from DLL `AppImage_existsOption`.
    pub fn exists_option(&self, name: Option<&U16Str>) -> bool {
        self.find_option_info(name).is_some()
    }
    /// Option mount root.
    pub fn option_mount_root_path(&self) -> &U16CStr {
        received!(self.client.server(), app_image).option_root_path()
    }
    /// Target `0x5EB120`/`0x5EB1B0`: empty component leaves root unchanged; empty root yields component unchanged;
    /// otherwise append a backslash only if root lacks either separator, then omit leading separators from the
    /// component. Drive prefixes are not interpreted as absolute paths. No filesystem I/O occurs.
    pub fn make_option_mount_path(&self, component: &U16Str) -> U16String {
        let root = self.option_mount_root_path().as_slice();
        let component = crate::payload::until_nul(component).as_slice();
        if root.is_empty() {
            return U16String::from_vec(component.to_vec());
        }
        if component.is_empty() {
            return U16String::from_vec(root.to_vec());
        }
        let first = component.iter().position(|unit| *unit != 92 && *unit != 47).unwrap_or(component.len());
        let component = &component[first..];
        let separator = !matches!(root.last(), Some(92 | 47));
        let mut result = Vec::with_capacity(root.len() + usize::from(separator) + component.len());
        result.extend_from_slice(root);
        if separator {
            result.push(92);
        }
        result.extend_from_slice(component);
        U16String::from_vec(result)
    }
}

impl Client {
    /// System metadata.
    pub fn system(&self) -> System<'_> {
        System { client: self }
    }
    /// LAN-install state.
    pub fn lan_install(&self) -> LanInstall<'_> {
        LanInstall { client: self }
    }
    /// Installed application/option images.
    pub fn app_image(&self) -> AppImage<'_> {
        AppImage { client: self }
    }
}
