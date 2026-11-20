//! The Unix part of a `NativeFs` open.

use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;

use crate::fs::{FileAccess, FileDisposition, FileOpen};

/// A read-only `OPEN_ALWAYS`: std's `create(true)` requires write access; `O_CREAT` itself does not.
pub(crate) fn open_options(open: &mut OpenOptions, options: FileOpen) {
    if options.access == FileAccess::Read && options.disposition == FileDisposition::OpenAlways {
        open.create(false).custom_flags(libc::O_CREAT);
    }
}
