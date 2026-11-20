//! The console window the daemon opens when `-w` or the keychip asks for it (`spec/controllers/lifecycle.md`
//! §3.14).
//!
//! This console belongs to the daemon itself, so it is an internal UI service, not an external backend.
//! [`Console`] is the App's seam; the process host supplies the implementation (`amdaemon-bin`'s Win32 console on
//! Windows, elsewhere [`NoConsole`]).

use std::fmt::Debug;

/// The process console.
pub trait Console: Debug {
    /// `Console::open` with a title (`0x140052250`): `AllocConsole`, rebind stdout/stderr to `CONOUT$`,
    /// `SetConsoleTitleW(title)`. Returns whether a console was allocated.
    fn allocate(&mut self, title: &str) -> bool;

    /// `FreeConsole` (`Console` destructor `0x1400521F0`, only when [`Self::allocate`] succeeded).
    fn free(&mut self);
}

/// The console of a platform without Win32 consoles: none can be allocated, as when `AllocConsole` fails.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoConsole;

impl Console for NoConsole {
    fn allocate(&mut self, _title: &str) -> bool {
        false
    }

    fn free(&mut self) {}
}
