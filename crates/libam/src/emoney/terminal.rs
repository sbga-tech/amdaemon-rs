//! Terminal identity and certificate staging below AMFS. Directory creation uses the shared cabinet-path
//! UTF-16/CP932 preconditions; certificate writes deny other handles and request durability before SDK import.

use std::io::Write;
use std::time::SystemTime;

use crate::registry_keys::MOUNT_KEY;
use backend::{Backend, Fs, KeyMode, RegistryAccess, RegistryGuard, RegistryOptions};

/// Longest terminal id (31 wide characters including the terminator).
const ID_MAX: usize = 30;

/// `0x140270250`: `<AMFS>\emoney\` from a direct, unguarded REG_SZ query with a 520-byte bound.
/// This wrapper does not participate in the ordinary AMFS amy contention/retry protocol.
pub fn resolve_dir(backend: &mut Backend) -> Option<String> {
    let options = RegistryOptions { mode: KeyMode::Open, access: RegistryAccess::Read, guard: RegistryGuard::Direct };
    let mount = backend.registry.read_text(MOUNT_KEY, options, "AMFS", 520).ok()?;
    let mut dir = mount;
    if !dir.is_empty() && !dir.ends_with('\\') {
        dir.push('\\');
    }
    dir.push_str("emoney\\");
    Some(dir)
}

/// The terminal info record (`ctx+0x...`, 9.2).
#[derive(Debug, Clone, Default)]
pub struct Terminal {
    /// The certificate directory, with a trailing backslash.
    pub dir: String,
    /// The terminal id (at most 30 characters).
    pub id: String,
    /// The terminal serial (the 11-character derived string).
    pub serial: String,
    /// The keychip serial block (`+0x4AA`): its 11-character derived string (`+0x24`), empty while the dongle's
    /// block is invalid.
    pub keychip: String,
    /// The de-obfuscated PKCS#12 password.
    pub password: String,
    /// The certificate path, empty when there is none.
    pub certificate: String,
    /// The certificate was accepted by the SDK (`+0x49D`).
    pub certificate_accepted: bool,
}

impl Terminal {
    /// `0x140270B20`: the directory exists or passes the shared UTF-16/CP932 creation boundary.
    pub fn ensure_dir(&self, paths: &dyn Fs) -> bool {
        crate::platform::storage::create_folder(paths, &self.dir) == 0
    }

    /// `0x140270430(serial, password, rescan, keychipBlock)` (state 3): `false` without a serial. With `rescan`
    /// the newest `*.p12` of the directory becomes the certificate and its stem the terminal id. The keychip block
    /// is copied whether it is valid or not; an invalid one leaves the string empty.
    pub fn set(
        &mut self,
        serial: Option<&str>,
        keychip: Option<&str>,
        password: &str,
        rescan: bool,
        paths: &dyn Fs,
    ) -> bool {
        let Some(serial) = serial else { return false };
        if rescan {
            self.scan(paths);
        }
        self.password = password.to_owned();
        self.serial = serial.to_owned();
        self.keychip = keychip.unwrap_or_default().to_owned();
        true
    }

    /// `0x140270C00`: the newest `*.p12` (greatest last-write time) of the directory; a stem of 31 or more
    /// characters leaves the id unchanged.
    fn scan(&mut self, paths: &dyn Fs) {
        let Ok(entries) = std::fs::read_dir(paths.map(&self.dir)) else { return };
        let mut newest: Option<(SystemTime, String)> = None;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.to_ascii_lowercase().ends_with(".p12") {
                continue;
            }
            let time = entry.metadata().and_then(|meta| meta.modified()).unwrap_or(SystemTime::UNIX_EPOCH);
            if newest.as_ref().is_none_or(|(best, _)| time > *best) {
                newest = Some((time, name));
            }
        }
        let Some((_, name)) = newest else { return };
        self.certificate = format!("{}{}", self.dir, name);
        if let Some((stem, _)) = name.rsplit_once('.')
            && stem.chars().count() <= ID_MAX
        {
            self.id = stem.to_owned();
        }
    }

    /// `0x1402707B0`: exclusively creates/truncates `<dir><id>.p12`, requires a complete write, requests a flush
    /// (its result is ignored), and closes before the caller imports the certificate into the SDK.
    pub fn store(&mut self, paths: &dyn Fs, id: &str, certificate: &[u8]) -> bool {
        let id: String = id.chars().take(ID_MAX).collect();
        if id.is_empty() || id.contains(['\\', '/', ':']) {
            return false;
        }
        let path = format!("{}{}.p12", self.dir, id);
        let Ok(mut file) = paths.create_exclusive(&paths.map(&path)) else { return false };
        if file.write(certificate).ok() != Some(certificate.len()) {
            return false;
        }
        let _ = paths.flush(&file);
        drop(file);
        self.id = id;
        self.certificate = path;
        self.certificate_accepted = false;
        true
    }

    /// `0x140270A30`: deletes the certificate file and forgets its path.
    pub fn delete(&mut self, paths: &dyn Fs) {
        if !self.certificate.is_empty() {
            let _ = std::fs::remove_file(paths.map(&self.certificate));
            self.certificate.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use backend::mock::SimFs;

    #[test]
    fn certificate_directory_capacity_counts_cp932_and_existing_directories_bypass_it() {
        let root = tempfile::tempdir().unwrap();
        let paths = SimFs::new(root.path());
        let base = format!("R:\\{}\\{}\\{}", "日".repeat(50), "日".repeat(50), "日".repeat(25));
        // 260 CP932 bytes including trailing separator and NUL fits; 261 does not. Each host component
        // fits its byte limit, so the cabinet conversion boundary decides.
        let mut terminal = Terminal { dir: format!("{base}aaa\\"), ..Terminal::default() };
        assert!(terminal.ensure_dir(&paths));
        assert!(paths.map(&terminal.dir).is_dir());
        assert!(terminal.store(&paths, "TERM", b"complete certificate"));
        assert_eq!(std::fs::read(paths.map(&terminal.certificate)).unwrap(), b"complete certificate");

        terminal.dir = format!("{base}aaaa\\");
        assert!(!terminal.ensure_dir(&paths));
        assert!(!paths.map(&terminal.dir).exists());
        std::fs::create_dir_all(paths.map(&terminal.dir)).unwrap();
        assert!(terminal.ensure_dir(&paths));
    }
}
