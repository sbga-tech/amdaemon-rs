//! The `amdaemon` executable (`wWinMain`, `0x140013360`): the daemon on the platform's own services, IPC objects
//! and libam backend, with the `tracing` subscriber that writes the log. On Windows the loader resolves the
//! backend's mandatory vendor imports before entry; on a platform without the hidden window, initialisation fails
//! after the banner and the process ends with `wWinMain`'s 0.

// The original allocates a console only when its explicit console policy requests one. Ignored off Windows.
#![windows_subsystem = "windows"]

fn main() {
    std::process::exit(amdaemon_bin::run(|| Ok(backend::Backend::default()), amdaemon_bin::amdipc));
}
