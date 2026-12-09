//! Cabinet drives below one host directory, configurable volume identities, path-resolution directories and raw
//! open failures. Files use native access/disposition/flush operations; Win32 sharing is enforced on Windows and can
//! be fault-injected with error 32 on other hosts. Open contracts and empty-print-name junction payloads remain
//! observable.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use crate::fs::{Directories, DriveType, File, FileOpen, Fs, Metadata, NativeFs, ReadDir, mount_point_reparse};

/// Every drive letter becomes a directory below one root: `Y:\a\b` maps to `<root>/y/a/b`. Absolute host
/// paths remain absolute. Volume labels and raw errors are independent of the mapping, like Win32 queries.
#[derive(Debug, Clone)]
pub struct SimFs {
    root: PathBuf,
    volumes: BTreeMap<u8, (DriveType, String)>,
    dos_devices: BTreeMap<u8, Vec<u16>>,
    open_errors: BTreeMap<PathBuf, i32>,
    available_bytes: Option<u64>,
    directories: Directories,
    /// Requested native open contracts, in order.
    pub opens: RefCell<Vec<(PathBuf, FileOpen)>>,
    /// Exact mount-point payloads of successful directory-link creations.
    pub reparse_points: RefCell<BTreeMap<PathBuf, Vec<u8>>>,
}

impl SimFs {
    /// Paths below `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            volumes: BTreeMap::new(),
            dos_devices: BTreeMap::new(),
            open_errors: BTreeMap::new(),
            available_bytes: None,
            directories: Directories::process(),
            opens: RefCell::new(Vec::new()),
            reparse_points: RefCell::new(BTreeMap::new()),
        }
    }

    /// The root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Set a drive identity without creating its mapped directory. Labels are queried with Win32's 37-unit cap.
    pub fn set_volume(&mut self, letter: u8, drive_type: DriveType, label: impl Into<String>) {
        self.volumes.insert(letter.to_ascii_uppercase(), (drive_type, label.into()));
    }

    /// Set the raw DOS-device target multi-string independently of drive type and volume label.
    pub fn set_dos_device(&mut self, letter: u8, targets: Vec<u16>) {
        self.dos_devices.insert(letter.to_ascii_uppercase(), targets);
    }

    /// Inject an open failure at a mapped host path, preserving the supplied Win32 error number.
    pub fn set_open_error(&mut self, path: impl Into<PathBuf>, code: i32) {
        self.open_errors.insert(path.into(), code);
    }

    /// Override AMFS capacity for delivery preflight without filling the host volume.
    pub fn set_available_space(&mut self, bytes: u64) {
        self.available_bytes = Some(bytes);
    }

    /// Set the current directory that [`Fs::full_path`] resolves against: an absolute Windows path, drive-rooted or
    /// UNC. The process's own current directory until then.
    pub fn set_current_directory(&mut self, directory: impl Into<String>) {
        self.directories.current = directory.into();
    }

    /// Set drive `drive`'s current directory for [`Fs::full_path`]. False for anything but an ASCII letter.
    pub fn set_drive_directory(&mut self, drive: char, directory: impl Into<String>) -> bool {
        if !drive.is_ascii_alphabetic() {
            return false;
        }
        self.directories.drives[drive.to_ascii_uppercase() as usize - 'A' as usize] = Some(directory.into());
        true
    }
}

impl Fs for SimFs {
    fn map(&self, cabinet_path: &str) -> PathBuf {
        if cabinet_path.starts_with('/') {
            return cabinet_path.split(['\\', '/']).filter(|part| !part.is_empty()).fold(
                PathBuf::from("/"),
                |mut out, part| {
                    out.push(part);
                    out
                },
            );
        }
        let mut parts = cabinet_path.split(['\\', '/']).filter(|part| !part.is_empty());
        let mut out = self.root.clone();
        match parts.next() {
            Some(first) if first.len() == 2 && first.ends_with(':') => out.push(first[..1].to_ascii_lowercase()),
            Some(first) => out.push(first),
            None => {}
        }
        out.extend(parts);
        out
    }

    /// Windows' path rules against the configured directories.
    fn full_path(&self, path: &str) -> String {
        self.directories.resolve(path)
    }

    fn open(&self, path: &Path, options: FileOpen) -> io::Result<File> {
        self.opens.borrow_mut().push((path.to_owned(), options));
        if let Some(code) = self.open_errors.get(path) {
            return Err(io::Error::from_raw_os_error(*code));
        }
        NativeFs.open(path, options)
    }

    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        NativeFs.metadata(path)
    }

    fn attributes(&self, path: &Path) -> io::Result<Metadata> {
        NativeFs.attributes(path)
    }

    fn link_metadata(&self, path: &Path) -> io::Result<Metadata> {
        NativeFs.link_metadata(path)
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        NativeFs.create_dir(path)
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        NativeFs.create_dir_all(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<ReadDir> {
        NativeFs.read_dir(path)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        NativeFs.remove_file(path)
    }

    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        NativeFs.remove_dir(path)
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        NativeFs.remove_dir_all(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        NativeFs.rename(from, to)
    }

    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        NativeFs.copy(from, to)
    }

    fn available_space(&self, directory: &Path) -> io::Result<u64> {
        self.available_bytes.map_or_else(|| NativeFs.available_space(directory), Ok)
    }

    fn drive_type(&self, letter: u8) -> DriveType {
        self.volumes.get(&letter.to_ascii_uppercase()).map_or(DriveType::NoRootDirectory, |volume| volume.0)
    }

    fn volume_label(&self, letter: u8) -> io::Result<String> {
        let (_, label) =
            self.volumes.get(&letter.to_ascii_uppercase()).ok_or_else(|| io::Error::from_raw_os_error(3))?;
        if label.encode_utf16().count() >= 37 {
            return Err(io::Error::from_raw_os_error(234));
        }
        Ok(label.clone())
    }

    fn dos_device(&self, letter: u8) -> io::Result<Vec<u16>> {
        let targets =
            self.dos_devices.get(&letter.to_ascii_uppercase()).ok_or_else(|| io::Error::from_raw_os_error(2))?;
        if targets.len() > 260 {
            return Err(io::Error::from_raw_os_error(122));
        }
        Ok(targets.clone())
    }

    fn create_dir_link(&self, target: &Path, link: &Path) -> io::Result<()> {
        let substitute: Vec<u16> = r"\??\".encode_utf16().chain(target.to_string_lossy().encode_utf16()).collect();
        let data = mount_point_reparse(&substitute)?;
        NativeFs.create_dir_link(target, link)?;
        self.reparse_points.borrow_mut().insert(link.to_owned(), data);
        Ok(())
    }

    fn remove_dir_link(&self, link: &Path) -> io::Result<()> {
        NativeFs.remove_dir_link(link)?;
        self.reparse_points.borrow_mut().remove(link);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letters_become_lower_case_directories() {
        let fs = SimFs::new("/r");
        assert_eq!(fs.map(r"Y:\sub\file.dat"), Path::new("/r/y/sub/file.dat"));
        assert_eq!(fs.map("C:/Users/AppUser/"), Path::new("/r/c/Users/AppUser"));
    }
}
