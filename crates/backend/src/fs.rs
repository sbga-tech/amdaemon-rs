//! Cabinet path mapping and observable filesystem operations: volume identity, explicit access/sharing and
//! creation disposition, durable flushes, and directory links. Errors retain raw Win32 codes; the mapped native
//! backend distinguishes an absent leaf (2) from an absent parent (3), even on hosts that use one ENOENT code.
//!
//! `std::fs::OpenOptions` already supplies the maintained cross-platform open/flush implementation. The APM
//! mount-point payload is binary-specific: the `junction` crate also writes a print name, which this cabinet does
//! not. [`mount_point_reparse`] therefore encodes the small documented Win32 buffer rather than changing that
//! dependency's behavior.
//!
//! # Consumer contracts
//! Delivery ICF writable locks use `open` with `ReadWrite`, `NONE`, `OpenExisting`; staging can use
//! `create_exclusive` and `flush`. NetInstall's SEGA_INS discovery uses `drive_type`/`volume_label`, while its
//! optical-drive check uses `dos_device` in A-Z cabinet space. ABaaS retains share-read-only upload handles and
//! opens deletion candidates for data-read eligibility before inspecting their handle metadata.
//! EWF interception belongs to `open` and CRT-style `metadata`, never `map`; directory creation, enumeration
//! and deletion keep the plain mapped path. Whole-file consumers must open through this trait as well.

use std::ffi::OsStr;
use std::fmt::Debug;
use std::fs::OpenOptions;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Desired file access, independent of the access granted to other handles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileAccess {
    /// `GENERIC_READ`.
    Read,
    /// `GENERIC_WRITE`.
    Write,
    /// `GENERIC_READ | GENERIC_WRITE`.
    ReadWrite,
}

/// Win32 sharing flags. `NONE` denies every competing handle, including other readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShareMode(u32);

impl ShareMode {
    /// No shared access.
    pub const NONE: Self = Self(0);
    /// Other handles may read.
    pub const READ: Self = Self(1);
    /// Other handles may write.
    pub const WRITE: Self = Self(2);
    /// Other handles may delete or rename.
    pub const DELETE: Self = Self(4);
    /// Other handles may read and write.
    pub const READ_WRITE: Self = Self(3);
    /// Other handles may read, write, delete and rename.
    pub const ALL: Self = Self(7);

    /// Raw `FILE_SHARE_*` mask.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Win32 file creation disposition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileDisposition {
    /// Fail unless the file exists.
    OpenExisting,
    /// Create or truncate the file.
    CreateAlways,
    /// Fail if the file already exists.
    CreateNew,
    /// Open or create without truncation.
    OpenAlways,
    /// Truncate an existing file; do not create a missing file.
    TruncateExisting,
}

/// Explicit open contract; paths passed to [`Fs::open`] have already been mapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileOpen {
    /// Access required by this handle.
    pub access: FileAccess,
    /// Access permitted to competing handles on Windows.
    pub share: ShareMode,
    /// Existence/creation/truncation behavior.
    pub disposition: FileDisposition,
    /// Request `FILE_FLAG_WRITE_THROUGH` on Windows.
    pub write_through: bool,
}

/// `GetDriveTypeW` results. The log-volume scan rejects only `NoRootDirectory`, not `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum DriveType {
    /// Type could not be determined.
    Unknown = 0,
    /// The drive has no root directory.
    NoRootDirectory = 1,
    /// Removable medium.
    Removable = 2,
    /// Fixed disk.
    Fixed = 3,
    /// Network drive.
    Remote = 4,
    /// CD-ROM drive (NetInstall's drive check).
    CdRom = 5,
    /// RAM disk.
    RamDisk = 6,
}

pub trait FileHandle: Read + Write + Seek + Debug {
    fn metadata(&self) -> io::Result<Metadata>;

    fn set_len(&self, len: u64) -> io::Result<()>;

    fn sync_all(&self) -> io::Result<()>;

    fn sync_data(&self) -> io::Result<()> {
        self.sync_all()
    }
}

pub type File = Box<dyn FileHandle>;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Metadata {
    pub len: u64,
    pub is_file: bool,
    pub is_dir: bool,
    pub modified: Option<SystemTime>,
    pub system: bool,
    pub is_link: bool,
}

impl From<&std::fs::Metadata> for Metadata {
    fn from(metadata: &std::fs::Metadata) -> Self {
        Self {
            len: metadata.len(),
            is_file: metadata.is_file(),
            is_dir: metadata.is_dir(),
            modified: metadata.modified().ok(),
            #[cfg(windows)]
            system: crate::windows::fs::is_system(metadata),
            #[cfg(not(windows))]
            system: false,
            is_link: metadata.file_type().is_symlink(),
        }
    }
}

impl FileHandle for std::fs::File {
    fn metadata(&self) -> io::Result<Metadata> {
        std::fs::File::metadata(self).map(|metadata| Metadata::from(&metadata))
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        std::fs::File::set_len(self, len)
    }

    fn sync_all(&self) -> io::Result<()> {
        std::fs::File::sync_all(self)
    }

    fn sync_data(&self) -> io::Result<()> {
        std::fs::File::sync_data(self)
    }
}

#[derive(Debug)]
pub struct DirEntry {
    pub path: PathBuf,
    pub metadata: io::Result<Metadata>,
}

impl DirEntry {
    pub fn file_name(&self) -> &OsStr {
        self.path.file_name().unwrap_or_default()
    }
}

pub struct ReadDir(Box<dyn Iterator<Item = io::Result<DirEntry>>>);

impl ReadDir {
    pub fn new(entries: impl Iterator<Item = io::Result<DirEntry>> + 'static) -> Self {
        Self(Box::new(entries))
    }
}

impl Iterator for ReadDir {
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}

impl Debug for ReadDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReadDir")
    }
}

/// Maps cabinet paths and implements filesystem effects that differ between operating systems.
pub trait Fs {
    /// The host path of `cabinet_path` (`X:\dir\file`, either slash accepted).
    fn map(&self, cabinet_path: &str) -> PathBuf;

    /// The absolute path a cabinet path spelling resolves to, as `GetFullPathNameW` gives it (`0x14005BC30`):
    /// against the cabinet's current and per-drive current directories, with Windows' path rules; empty when it
    /// cannot be resolved. `path` holds no NUL. Callers compare the text exactly, so implementations add no other
    /// canonicalisation (no symbolic links, no case folding). There is no default: a wrapper forwards it, so it
    /// cannot silently replace the Windows answer with the portable model.
    fn full_path(&self, path: &str) -> String;

    /// Bytes available to the current user on the volume containing this mapped AMFS directory.
    /// Delivery compares against the unsigned expected-minus-existing image length before any request.
    fn available_space(&self, directory: &Path) -> io::Result<u64> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            fs2::available_space(directory)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = directory;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Open with explicit access, sharing and disposition. Preserve `io::Error::raw_os_error()` rather than
    /// collapsing Win32 file-not-found (2), path-not-found (3) and sharing-violation (32) into `ErrorKind`.
    /// Non-Windows native files support disposition and access, but not Win32 handle-sharing enforcement.
    fn open(&self, path: &Path, options: FileOpen) -> io::Result<File>;

    /// CRT-style file stat on an already mapped path, following symbolic links. Filesystem wrappers may filter
    /// this operation independently of directory creation, enumeration, deletion and Win32 attribute queries.
    fn metadata(&self, path: &Path) -> io::Result<Metadata>;

    fn attributes(&self, path: &Path) -> io::Result<Metadata>;

    /// Like [`Fs::attributes`], without following a symbolic link or junction at the final component. A medium
    /// without links answers as `attributes` does.
    fn link_metadata(&self, path: &Path) -> io::Result<Metadata> {
        self.attributes(path)
    }

    fn create_dir(&self, path: &Path) -> io::Result<()>;

    fn read_dir(&self, path: &Path) -> io::Result<ReadDir>;

    fn remove_file(&self, path: &Path) -> io::Result<()>;

    fn remove_dir(&self, path: &Path) -> io::Result<()>;

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;

    fn is_dir(&self, path: &Path) -> bool {
        self.attributes(path).is_ok_and(|attributes| attributes.is_dir)
    }

    fn is_file(&self, path: &Path) -> bool {
        self.attributes(path).is_ok_and(|attributes| attributes.is_file)
    }

    fn exists(&self, path: &Path) -> bool {
        self.attributes(path).is_ok()
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        match self.create_dir(path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) if self.is_dir(path) => return Ok(()),
            Err(error) => return Err(error),
        }
        match path.parent() {
            Some(parent) => self.create_dir_all(parent)?,
            None => return Err(io::Error::other("failed to create the whole directory tree")),
        }
        match self.create_dir(path) {
            Ok(()) => Ok(()),
            Err(_) if self.is_dir(path) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        for entry in self.read_dir(path)? {
            let entry = entry?;
            if entry.metadata?.is_dir {
                self.remove_dir_all(&entry.path)?;
            } else {
                self.remove_file(&entry.path)?;
            }
        }
        self.remove_dir(path)
    }

    /// Read a whole file through the open seam, retaining ordinary std file sharing. Handle metadata sizes the
    /// allocation; it is not a separate path stat and therefore sees exactly the opened file.
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut file = self.open(
            path,
            FileOpen {
                access: FileAccess::Read,
                share: ShareMode::ALL,
                disposition: FileDisposition::OpenExisting,
                write_through: false,
            },
        )?;
        let mut bytes = Vec::with_capacity(file.metadata()?.len.try_into().unwrap_or(0));
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Read UTF-8 text through the open seam, with the same invalid-UTF-8 failure as std file reads.
    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        String::from_utf8(self.read(path)?).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    /// Create/truncate and write a complete file through the open seam, with ordinary std file sharing.
    /// Consumers requiring exclusive access or an explicit durable flush must use `open`/`flush` directly.
    fn write(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        self.open(
            path,
            FileOpen {
                access: FileAccess::Write,
                share: ShareMode::ALL,
                disposition: FileDisposition::CreateAlways,
                write_through: false,
            },
        )?
        .write_all(bytes)
    }

    /// Flush the handle's buffered data to the medium (`FlushFileBuffers` on Windows). Call before closing when
    /// the consumer of a staged file must not observe a successful write before the durability request.
    fn flush(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }

    /// Copy a file over `to`, replacing an existing one: the original's `CopyFileW(from, to, FALSE)`.
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.write(to, &self.read(from)?)
    }

    /// Drive identity for an ASCII A-Z letter (case-insensitive), without mapping its cabinet root.
    fn drive_type(&self, _letter: u8) -> DriveType {
        DriveType::NoRootDirectory
    }

    /// Read the drive's volume label, using the original 37-WCHAR capacity. An unavailable or overlong label is
    /// an error, not an empty successful label. Query after `drive_type`; the first matching volume wins.
    fn volume_label(&self, _letter: u8) -> io::Result<String> {
        Err(io::Error::from_raw_os_error(3))
    }

    /// Query a DOS drive name (`A:` through `Z:`) with QueryDosDeviceW's 260-WCHAR target capacity. The raw
    /// NUL-separated targets are retained so wrappers can apply the native DVD filter before consumers inspect
    /// the first target. Missing names and buffer failures are errors, not empty successful targets.
    fn dos_device(&self, _letter: u8) -> io::Result<Vec<u16>> {
        Err(io::Error::from_raw_os_error(2))
    }

    /// Existing backup device, shared read/write, with write-through requested on Windows.
    fn open_backup_file(&self, path: &Path) -> io::Result<File> {
        self.open(
            path,
            FileOpen {
                access: FileAccess::ReadWrite,
                share: ShareMode::READ_WRITE,
                disposition: FileDisposition::OpenExisting,
                write_through: true,
            },
        )
    }

    /// Read an existing file with share mode zero: payment resources/environment and ICF provider opens.
    fn open_exclusive(&self, path: &Path) -> io::Result<File> {
        self.open(
            path,
            FileOpen {
                access: FileAccess::Read,
                share: ShareMode::NONE,
                disposition: FileDisposition::OpenExisting,
                write_through: false,
            },
        )
    }

    /// Write with share mode zero and `CREATE_ALWAYS`: payment certificates and delivery staging files.
    fn create_exclusive(&self, path: &Path) -> io::Result<File> {
        self.open(
            path,
            FileOpen {
                access: FileAccess::Write,
                share: ShareMode::NONE,
                disposition: FileDisposition::CreateAlways,
                write_through: false,
            },
        )
    }

    /// Create the APM directory link. On Windows the mount-point substitute name is `\??\` plus the exact
    /// target spelling (including its trailing separator), the print name is empty and data length is
    /// substitute-name byte length + 12. `link` may be absent or an empty directory created by the shared
    /// cabinet-path preconditions. Other hosts replace that empty directory with a symbolic link.
    fn create_dir_link(&self, target: &Path, link: &Path) -> io::Result<()>;

    /// Remove a link without touching its target.
    fn remove_dir_link(&self, link: &Path) -> io::Result<()>;
}

/// Encode a mount-point reparse buffer with an empty print name. `substitute_name` is an unterminated NT path,
/// normally `\??\` followed by the cabinet target. Offsets and lengths are in bytes, not UTF-16 units.
pub fn mount_point_reparse(substitute_name: &[u16]) -> io::Result<Vec<u8>> {
    let bytes = substitute_name
        .len()
        .checked_mul(2)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| usize::from(*n) + 20 <= 16 * 1024)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "junction target is too long"))?;
    let mut data = Vec::with_capacity(usize::from(bytes) + 20);
    data.extend_from_slice(&0xA000_0003u32.to_le_bytes());
    data.extend_from_slice(&(bytes + 12).to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&bytes.to_le_bytes());
    data.extend_from_slice(&(bytes + 2).to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    for unit in substitute_name {
        data.extend_from_slice(&unit.to_le_bytes());
    }
    data.extend_from_slice(&[0; 4]);
    Ok(data)
}

/// Native path mapping and files; non-Windows directory links use the maintained `symlink` crate.
#[derive(Debug, Clone, Copy, Default)]
pub struct NativeFs;

impl Fs for NativeFs {
    fn map(&self, cabinet_path: &str) -> PathBuf {
        PathBuf::from(cabinet_path)
    }

    /// Windows' path rules against the process's current directory (a Unix one stands for drive `C:`'s), with
    /// no per-drive directories. Unlike `GetFullPathNameW` it keeps trailing dots and spaces and treats device names
    /// (`CON`, `NUL`, `COM1`) as ordinary names.
    fn full_path(&self, path: &str) -> String {
        Directories::process().resolve(path)
    }

    fn metadata(&self, path: &Path) -> io::Result<Metadata> {
        std::fs::metadata(path).map(|metadata| Metadata::from(&metadata))
    }

    fn attributes(&self, path: &Path) -> io::Result<Metadata> {
        std::fs::metadata(path).map(|metadata| Metadata::from(&metadata))
    }

    fn link_metadata(&self, path: &Path) -> io::Result<Metadata> {
        std::fs::symlink_metadata(path).map(|metadata| Metadata::from(&metadata))
    }

    fn create_dir(&self, path: &Path) -> io::Result<()> {
        std::fs::create_dir(path)
    }

    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        std::fs::create_dir_all(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<ReadDir> {
        Ok(ReadDir::new(std::fs::read_dir(path)?.map(|entry| {
            entry.map(|entry| DirEntry {
                path: entry.path(),
                metadata: entry.metadata().map(|metadata| Metadata::from(&metadata)),
            })
        })))
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }

    fn remove_dir(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_dir(path)
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        std::fs::remove_dir_all(path)
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }

    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::copy(from, to).map(drop)
    }

    fn open(&self, path: &Path, options: FileOpen) -> io::Result<File> {
        let mut open = OpenOptions::new();
        open.read(matches!(options.access, FileAccess::Read | FileAccess::ReadWrite))
            .write(matches!(options.access, FileAccess::Write | FileAccess::ReadWrite));
        match options.disposition {
            FileDisposition::OpenExisting => {}
            FileDisposition::CreateAlways => {
                open.create(true).truncate(true);
            }
            FileDisposition::CreateNew => {
                open.create_new(true);
            }
            FileDisposition::OpenAlways => {
                open.create(true);
            }
            FileDisposition::TruncateExisting => {
                open.truncate(true);
            }
        }
        #[cfg(unix)]
        crate::unix::fs::open_options(&mut open, options);
        #[cfg(windows)]
        crate::windows::fs::open_options(&mut open, options);
        let result = open.open(path);
        #[cfg(not(windows))]
        let result = result.map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                return io::Error::from_raw_os_error(if path.parent().is_some_and(Path::is_dir) { 2 } else { 3 });
            }
            error
        });
        result.map(|file| Box::new(file) as File)
    }

    fn create_dir_link(&self, target: &Path, link: &Path) -> io::Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            if link.is_dir() {
                std::fs::remove_dir(link)?;
            }
            symlink::symlink_dir(target, link)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (target, link);
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    fn remove_dir_link(&self, link: &Path) -> io::Result<()> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            symlink::remove_symlink_dir(link)
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = link;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

/// A Windows current directory and per-drive current directories: the state `GetFullPathNameW` resolves relative
/// spellings against. [`Directories::resolve`] applies Windows' path rules without the operating system, the
/// portable [`Fs::full_path`]. It is hand-written because the resolution of drive-relative spellings against
/// per-drive directories is specific to Win32; `std::path::absolute` does it only on Windows, through the API.
#[derive(Debug, Clone)]
pub(crate) struct Directories {
    /// The absolute current directory, drive-rooted or UNC.
    pub(crate) current: String,
    /// Drive `A..=Z`'s current directory, where known.
    pub(crate) drives: [Option<String>; 26],
}

impl Directories {
    /// `current` as the absolute Windows current directory (drive-rooted or UNC); no per-drive directories.
    pub(crate) fn new(current: impl Into<String>) -> Self {
        Self { current: current.into(), drives: Default::default() }
    }

    /// The process's current directory. A Unix one (`/home/x`) stands for drive `C:`'s (`C:\home\x`).
    pub(crate) fn process() -> Self {
        let current = std::env::current_dir().map(|path| path.to_string_lossy().replace('/', "\\")).unwrap_or_default();
        if current.starts_with('\\') && !current.starts_with(r"\\") {
            Self::new(format!("C:{current}"))
        } else {
            Self::new(current)
        }
    }

    /// The full path of `path`; empty when the state cannot resolve it.
    pub(crate) fn resolve(&self, path: &str) -> String {
        if path.is_empty() {
            return String::new();
        }
        // Extended/device prefixes are already absolute; Win32 does not apply ordinary DOS normalization.
        if path.starts_with(r"\\?\") || path.starts_with(r"\\.\") {
            return path.to_owned();
        }
        let path = path.replace('/', "\\");
        let current = self.current.replace('/', "\\");
        let absolute = if path.starts_with(r"\\") {
            path
        } else if has_drive(&path) {
            if path.as_bytes().get(2) == Some(&b'\\') {
                path
            } else {
                let drive = path.as_bytes()[0].to_ascii_uppercase();
                let base = if has_drive(&current) && current.as_bytes()[0].to_ascii_uppercase() == drive {
                    current.as_str()
                } else {
                    self.drives[usize::from(drive - b'A')].as_deref().unwrap_or("")
                };
                let tail = &path[2..];
                if base.is_empty() {
                    format!("{}\\{tail}", &path[..2])
                } else if has_drive(base) && base.as_bytes().get(2) == Some(&b'\\') {
                    format!("{}{}\\{tail}", &path[..2], base[2..].trim_end_matches('\\'))
                } else {
                    return String::new();
                }
            }
        } else if path.starts_with('\\') {
            let Some((root, _)) = root_and_tail(&current) else { return String::new() };
            format!("{root}{path}")
        } else {
            if root_and_tail(&current).is_none() {
                return String::new();
            }
            format!("{}\\{path}", current.trim_end_matches('\\'))
        };
        let Some((root, tail)) = root_and_tail(&absolute) else { return String::new() };
        let trailing_separator = absolute.ends_with('\\');
        let mut parts = Vec::new();
        for part in tail.split('\\') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                part => parts.push(part),
            }
        }
        let mut result = String::with_capacity(absolute.len() + 1);
        result.push_str(root);
        if has_drive(root) || !parts.is_empty() || trailing_separator {
            result.push('\\');
        }
        for (index, part) in parts.iter().enumerate() {
            if index != 0 {
                result.push('\\');
            }
            result.push_str(part);
        }
        if trailing_separator && !result.ends_with('\\') {
            result.push('\\');
        }
        result
    }
}

fn has_drive(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Separates a drive/UNC root from its path without allowing `..` to consume a share name.
fn root_and_tail(path: &str) -> Option<(&str, &str)> {
    if has_drive(path) && path.as_bytes().get(2) == Some(&b'\\') {
        return Some((&path[..2], &path[3..]));
    }
    let unc = path.strip_prefix(r"\\")?;
    let server_end = unc.find('\\')?;
    if server_end == 0 {
        return None;
    }
    let share = &unc[server_end + 1..];
    let share_end = share.find('\\').unwrap_or(share.len());
    if share_end == 0 {
        return None;
    }
    let root_end = 2 + server_end + 1 + share_end;
    Some((&path[..root_end], path.get(root_end + 1..).unwrap_or("")))
}
