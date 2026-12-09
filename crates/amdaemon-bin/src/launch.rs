//! Single-instance guard of `wWinMain` (`spec/controllers/lifecycle.md` §1.4): the
//! [`InstanceLock`] the daemon runs behind.
//!
//! Windows uses the exact session-local mutex name ([`MUTEX_NAME`](amdaemon_server::daemon::MUTEX_NAME)), a
//! zero-timeout wait and accepts abandoned ownership. `named-lock` is retained only for host-side process models; wasm32 has no other process, so the lock is a registry of the names held by this module's checkers:
//! its Windows implementation adds a global prefix and cannot provide the native namespace contract.

use amdaemon_server::daemon::InstanceLock;
#[cfg(not(any(windows, target_arch = "wasm32")))]
use named_lock::{NamedLock, NamedLockGuard};
#[cfg(target_arch = "wasm32")]
use std::sync::Mutex;

#[cfg(target_arch = "wasm32")]
static HELD: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Holds the single-instance mutex and its ownership until process entry returns.
#[derive(Debug)]
pub struct LaunchChecker {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    acquired: bool,
    // The host model drops ownership before closing the lock.
    #[cfg(not(any(windows, target_arch = "wasm32")))]
    guard: Option<NamedLockGuard>,
    #[cfg(not(any(windows, target_arch = "wasm32")))]
    _lock: Option<NamedLock>,
    #[cfg(target_arch = "wasm32")]
    held: Option<String>,
}

impl LaunchChecker {
    /// Opens or creates `name` and tries to acquire it without waiting.
    ///
    /// Contention and all lock errors mean not first; an abandoned Windows mutex is acquired.
    #[cfg_attr(windows, allow(unsafe_code))]
    pub fn new(name: &str) -> Self {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::{WAIT_ABANDONED, WAIT_OBJECT_0};
            use windows_sys::Win32::System::Threading::{
                CreateMutexW, MUTEX_ALL_ACCESS, OpenMutexW, WaitForSingleObject,
            };
            let name: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            // SAFETY: name is NUL-terminated and remains live through both calls; no attributes or
            // inherited handles are requested. Any successfully opened handle is closed in Drop.
            let handle = unsafe {
                let opened = OpenMutexW(MUTEX_ALL_ACCESS, 0, name.as_ptr());
                if opened.is_null() { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) } else { opened }
            };
            let acquired = !handle.is_null()
                // SAFETY: this is the live handle returned by OpenMutexW/CreateMutexW.
                && matches!(unsafe { WaitForSingleObject(handle, 0) }, WAIT_OBJECT_0 | WAIT_ABANDONED);
            Self { handle, acquired }
        }
        #[cfg(not(any(windows, target_arch = "wasm32")))]
        {
            let lock = NamedLock::create(name).ok();
            let guard = lock.as_ref().and_then(|lock| lock.try_lock().ok());
            Self { guard, _lock: lock }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let mut held = HELD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let free = !held.iter().any(|taken| taken == name);
            if free {
                held.push(name.to_owned());
            }
            Self { held: free.then(|| name.to_owned()) }
        }
    }
}

impl InstanceLock for LaunchChecker {
    /// Whether this process acquired and still owns the single-instance lock.
    fn is_first(&self) -> bool {
        #[cfg(windows)]
        {
            self.acquired
        }
        #[cfg(not(any(windows, target_arch = "wasm32")))]
        {
            self.guard.is_some()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.held.is_some()
        }
    }
}

#[cfg(target_arch = "wasm32")]
impl Drop for LaunchChecker {
    fn drop(&mut self) {
        if let Some(name) = self.held.take() {
            let mut held = HELD.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            held.retain(|taken| *taken != name);
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // The guard owns the Win32 handle and releases it exactly once.
impl Drop for LaunchChecker {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::ReleaseMutex;
        if !self.handle.is_null() {
            // SAFETY: the checker owns the live handle; release only when this thread acquired it.
            unsafe {
                if self.acquired {
                    ReleaseMutex(self.handle);
                }
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A checker of `name` opened on another thread: a Win32 mutex is recursive for the thread that owns it.
    fn other_instance_is_first(name: &str) -> bool {
        let name = name.to_owned();
        std::thread::spawn(move || LaunchChecker::new(&name).is_first()).join().expect("checker thread")
    }

    #[test]
    fn a_second_instance_is_refused_until_the_first_exits() {
        let name = format!("AM Daemon test {}", std::process::id());
        let first = LaunchChecker::new(&name);
        assert!(first.is_first(), "the first instance owns the lock");
        assert!(!other_instance_is_first(&name), "a second instance is refused");
        drop(first);
        assert!(other_instance_is_first(&name), "the lock is free once the first instance is gone");
    }
}
