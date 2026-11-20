//! `amWorkaroundPreloadDatasec` (`spec/libam/platform.md` A.5) on Linux: the module pages of a process, one byte
//! read per page through `/proc/<pid>/mem`.
//!
//! Opening that file is the kernel's ptrace access check, the counterpart of `OpenProcess(PROCESS_VM_READ)`: a
//! missing process or a denied check fails the request. As in the original, an unreadable module list or page is
//! ignored. The process id is a Linux one: a Wine process reports its own Windows process id, which `/proc` does
//! not know.

use std::fs::File;
use std::os::unix::fs::FileExt;

use crate::{PreloadError, Preloader};

/// The page-in of a Linux process.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxPreloader;

impl Preloader for LinuxPreloader {
    fn preload(&mut self, process_id: u32) -> Result<(), PreloadError> {
        let process_id = if process_id == 0 { std::process::id() } else { process_id };
        let memory = File::open(format!("/proc/{process_id}/mem")).map_err(|_| PreloadError)?;
        let Ok(maps) = proc_maps::get_process_maps(process_id as proc_maps::Pid) else {
            return Ok(());
        };
        let page_size = rustix::param::page_size();
        let mut byte = [0u8; 1];
        // File-backed mappings are the modules; `[heap]`, `[stack]` and the other pseudo names are not paths.
        for range in maps.iter().filter(|range| {
            range.filename().is_some_and(|path| path.is_absolute()) && (range.is_read() || range.is_exec())
        }) {
            let end = range.start().saturating_add(range.size());
            for address in (range.start()..end).step_by(page_size) {
                let _ = memory.read_at(&mut byte, address as u64);
            }
        }
        Ok(())
    }
}
