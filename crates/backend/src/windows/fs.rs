//! Windows volume queries, explicit Win32 handle sharing, file copies and the APM empty-print-name junction
//! payload. The standard library supplies CreateFileW/FlushFileBuffers; windows-sys is used for operations without
//! an equivalent safe wrapper and for `CopyFileW`, which hook stacks expect in place of std's `CopyFileExW`.
//! `junction`'s payload is deliberately not used: it persists an extra print name.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Storage::FileSystem::{CopyFileW, GetDriveTypeW, GetVolumeInformationW, QueryDosDeviceW};
use windows_sys::Win32::System::IO::DeviceIoControl;

use crate::fs::{
    DirEntry, DriveType, File, FileAccess, FileDisposition, FileOpen, Fs, Metadata, NativeFs, ReadDir,
    mount_point_reparse,
};

/// The Windows part of a `NativeFs` open: the share mode, write-through, and a read-only `OPEN_ALWAYS` (std's
/// creation disposition needs write access, so the requested access is set back to `GENERIC_READ`).
pub(crate) fn open_options(open: &mut OpenOptions, options: FileOpen) {
    if options.access == FileAccess::Read && options.disposition == FileDisposition::OpenAlways {
        open.write(true).access_mode(0x8000_0000);
    }
    open.share_mode(options.share.bits()).custom_flags(if options.write_through { 0x8000_0000 } else { 0 });
}

fn describe(metadata: &fs::Metadata) -> Metadata {
    Metadata { system: metadata.file_attributes() & 0x4 != 0, ..Metadata::from(metadata) }
}

/// Cabinet paths are host paths. Volumes are inspected in cabinet drive-letter space; junctions preserve the
/// caller's target spelling rather than canonicalizing it (the original includes the trailing backslash).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsFs(NativeFs);

impl Fs for WindowsFs {
    fn map(&self, cabinet_path: &str) -> PathBuf {
        self.0.map(cabinet_path)
    }

    /// `GetFullPathNameW` through `std::path::absolute`, which returns `\\?\` paths unchanged.
    fn full_path(&self, path: &str) -> String {
        std::path::absolute(path).map(|full| full.to_string_lossy().into_owned()).unwrap_or_default()
    }

    fn open(&self, path: &Path, options: FileOpen) -> io::Result<File> {
        self.0.open(path, options)
    }

    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        fs::metadata(path).map(|metadata| describe(&metadata))
    }

    fn attributes(&self, path: &Path) -> io::Result<Metadata> {
        fs::metadata(path).map(|metadata| describe(&metadata))
    }

    fn link_metadata(&self, path: &Path) -> io::Result<Metadata> {
        fs::symlink_metadata(path).map(|metadata| describe(&metadata))
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        self.0.create_dir(path)
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.0.create_dir_all(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<ReadDir> {
        Ok(ReadDir::new(fs::read_dir(path)?.map(|entry| {
            entry.map(|entry| DirEntry { path: entry.path(), metadata: entry.metadata().map(|metadata| describe(&metadata)) })
        })))
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.0.remove_file(path)
    }

    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        self.0.remove_dir(path)
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        self.0.remove_dir_all(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.0.rename(from, to)
    }

    /// `CopyFileW`, the import the original has, not std's `CopyFileExW`: off-cabinet hook stacks redirect the
    /// daemon's file APIs by patching its imports, and segatools' `CopyFileExW` hook forwards to the `CopyFileW`
    /// original, which it only resolves for a module that imports `CopyFileW`.
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        let from: Vec<u16> = from.as_os_str().encode_wide().chain([0]).collect();
        let to: Vec<u16> = to.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: both buffers are NUL-terminated UTF-16 paths that outlive the synchronous call.
        if unsafe { CopyFileW(from.as_ptr(), to.as_ptr(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn drive_type(&self, letter: u8) -> DriveType {
        let Some(root) = drive_root(letter) else { return DriveType::Unknown };
        // SAFETY: root is a NUL-terminated four-WCHAR buffer alive for this call.
        match unsafe { GetDriveTypeW(root.as_ptr()) } {
            1 => DriveType::NoRootDirectory,
            2 => DriveType::Removable,
            3 => DriveType::Fixed,
            4 => DriveType::Remote,
            5 => DriveType::CdRom,
            6 => DriveType::RamDisk,
            _ => DriveType::Unknown,
        }
    }

    fn volume_label(&self, letter: u8) -> io::Result<String> {
        let root = drive_root(letter).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an A-Z drive"))?;
        let mut label = [0u16; 37];
        // SAFETY: root is terminated, label is writable for exactly the stated capacity, and optional output
        // pointers are null as permitted by GetVolumeInformationW.
        if unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                label.as_mut_ptr(),
                label.len() as u32,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let len = label.iter().position(|unit| *unit == 0).unwrap_or(label.len());
        Ok(String::from_utf16_lossy(&label[..len]))
    }

    fn dos_device(&self, letter: u8) -> io::Result<Vec<u16>> {
        let root = drive_root(letter).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not an A-Z drive"))?;
        let name = [root[0], 58, 0];
        let mut targets = [0u16; 260];
        // SAFETY: name is terminated and targets is writable for exactly the stated WCHAR capacity.
        let count = unsafe { QueryDosDeviceW(name.as_ptr(), targets.as_mut_ptr(), targets.len() as u32) };
        if count == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(targets[..count as usize].to_vec())
    }

    fn create_dir_link(&self, target: &Path, link: &Path) -> io::Result<()> {
        let substitute: Vec<u16> = r"\??\".encode_utf16().chain(target.as_os_str().encode_wide()).collect();
        let data = mount_point_reparse(&substitute)?;
        if !link.is_dir() {
            fs::create_dir(link)?;
        }
        let result = (|| {
            let file = OpenOptions::new().write(true).share_mode(0).custom_flags(0x0200_0000).open(link)?;
            let mut returned = 0;
            // SAFETY: the handle is owned and alive; data is a fully initialized mount-point buffer of the
            // stated length; this synchronous IOCTL has no output buffer or OVERLAPPED structure.
            if unsafe {
                DeviceIoControl(
                    file.as_raw_handle(),
                    0x0009_00A4,
                    data.as_ptr().cast(),
                    data.len() as u32,
                    ptr::null_mut(),
                    0,
                    &mut returned,
                    ptr::null_mut(),
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir(link);
        }
        result
    }

    fn remove_dir_link(&self, link: &Path) -> io::Result<()> {
        fs::remove_dir(link)
    }
}

fn drive_root(letter: u8) -> Option<[u16; 4]> {
    let letter = letter.to_ascii_uppercase();
    letter.is_ascii_uppercase().then_some([u16::from(letter), 58, 92, 0])
}
