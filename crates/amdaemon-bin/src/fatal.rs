//! The original's fatal condition on Win32: `__debugbreak` after a level 3/4 report (`spec/controllers/lifecycle.md`
//! §3.13). Without a debugger the breakpoint exception ends the process through the installed crash filter.

use amdaemon_server::manager::FatalPolicy;

/// Raises the breakpoint; the condition never returns to the daemon.
#[derive(Debug, Clone, Copy, Default)]
pub struct Breakpoint;

impl FatalPolicy for Breakpoint {
    fn fatal(&mut self, _reason: &str) {
        // TODO(rust-lang/rust#133724): use `core::arch::breakpoint()` once it is stable (needs an MSRV bump). It
        // emits the original's inline `__debugbreak` (`int3`) without `unsafe` or this extra `DebugBreak` import.
        // SAFETY: deliberately raises a process-fatal breakpoint, matching levels 3/4.
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::DebugBreak() };
        // A debugger may continue the breakpoint; a fatal daemon condition still cannot return.
        std::process::abort();
    }
}
