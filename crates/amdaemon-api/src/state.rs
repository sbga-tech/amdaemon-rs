//! The process-wide state behind the exports: the client, the exception queue, the handle table and the shared
//! string buffer (`spec/api/README.md`).
//!
//! The original keeps one library object, created by the first call of any export, and hands out pointers into
//! it. Here the first call creates an [`Api`] in a global; every export runs with exclusive access to it
//! ([`with`]). Errors of the client become exception records ([`Api::raise`]); the managed wrapper polls them
//! through the `Core_setExceptionHook_*` exports after each call.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::rc::Rc;
use std::sync::Mutex;

use amdaemon_client::{Category, Client, Error, RequestState};
use widestring::{U16CString, U16Str};

/// One raised error as the `Exception_*` exports read it (`amdaemon::Exception`). There is no captured stack, so
/// the text with and without the stack trace is the same.
#[derive(Debug)]
pub(crate) struct ExceptionRecord {
    pub category: Category,
    pub message: U16CString,
    pub file: U16CString,
    pub line: i32,
    pub function: U16CString,
    pub stack_trace: U16CString,
    pub text: U16CString,
}

impl ExceptionRecord {
    fn new(error: &Error) -> Self {
        let location = error.location();
        let text = format!(
            "{:?} exception\nFile: {}\nLine: {}\nMessage: {}",
            error.category(),
            location.file(),
            location.line(),
            error.message()
        );
        Self {
            category: error.category(),
            message: U16CString::from_str_truncate(error.message()),
            file: U16CString::from_str_truncate(location.file()),
            line: i32::try_from(location.line()).unwrap_or(-1),
            function: U16CString::new(),
            stack_trace: U16CString::new(),
            text: U16CString::from_str_truncate(&text),
        }
    }
}

/// Opaque object handles: small non-null integers the managed side stores and passes back, never dereferenced.
///
/// A handle names a facade object by kind and indices; asking for the same object again yields the same handle, and
/// a handle stays valid for the life of the process (the wrapper caches them).
#[derive(Debug, Default)]
pub(crate) struct Handles {
    by_key: HashMap<HandleKey, usize>,
    keys: Vec<HandleKey>,
}

/// The facade object a handle names: an area-chosen kind and up to three indices.
pub(crate) type HandleKey = (&'static str, [u32; 3]);

impl Handles {
    /// The handle of `(kind, indices)`.
    pub fn get(&mut self, kind: &'static str, indices: [u32; 3]) -> *mut c_void {
        let key = (kind, indices);
        let index = *self.by_key.entry(key).or_insert_with(|| {
            self.keys.push(key);
            self.keys.len()
        });
        std::ptr::without_provenance_mut(index)
    }

    /// The indices of `handle` when it names an object of `kind`.
    pub fn decode(&self, handle: *const c_void, kind: &'static str) -> Option<[u32; 3]> {
        self.key(handle).filter(|(k, _)| *k == kind).map(|(_, indices)| indices)
    }

    /// The object `handle` names.
    fn key(&self, handle: *const c_void) -> Option<HandleKey> {
        let index = (handle as usize).checked_sub(1)?;
        self.keys.get(index).copied()
    }
}

/// C API coin events are accepted by the native callback before managed code polls this queue.
#[derive(Debug)]
pub(crate) struct CoinEvent {
    pub sound: i32,
    pub count: i32,
    pub players: [i32; 8],
}

/// A queued sound owns terminated text until the corresponding bridge `done` call.
#[derive(Debug)]
pub(crate) struct SoundEvent {
    pub id: Option<U16CString>,
    pub path: Option<U16CString>,
}

/// The language bridges retain events independently of hook registration. Queues have no fixed event limit;
/// only each coin event's player payload is limited to eight entries (`payment.md` §6).
#[derive(Debug, Default)]
pub(crate) struct PaymentBridge {
    pub coins: Rc<RefCell<VecDeque<Box<CoinEvent>>>>,
    pub sounds: Rc<RefCell<VecDeque<Box<SoundEvent>>>>,
    /// `(pending, done)` of the amount-pay acknowledgement bridge, not the request executor.
    pub amount: Rc<Cell<(bool, bool)>>,
}

/// Everything the exports share.
#[derive(Debug)]
pub(crate) struct Api {
    pub client: Client,
    pub handles: Handles,
    pub payment: PaymentBridge,
    /// The request states handed out, one slot per request kind and object: a slot keeps the latest state.
    requests: HashMap<HandleKey, RequestState>,
    /// `Core_setExceptionHook_register` was called (and not reset).
    exception_hook: bool,
    /// Errors the library raised through its hook during the running export, awaiting [`Api::raise`].
    raised: Rc<RefCell<Vec<Error>>>,
    exceptions: VecDeque<Box<ExceptionRecord>>,
    /// The shared string buffer: valid until the next export that returns text through it.
    text: U16CString,
}

/// The errors the client has raised since a chain of facade calls began.
pub(crate) struct Steps {
    raised: Rc<RefCell<Vec<Error>>>,
    seen: usize,
}

impl Steps {
    /// Passes `value` on unless a call of the chain has failed, then fails with that call's error.
    pub fn check<T>(&self, value: T) -> Result<T, Error> {
        self.raised.borrow().get(self.seen).map_or(Ok(value), |error| Err(error.clone()))
    }
}

impl Api {
    fn new() -> Self {
        Self {
            client: Client::connect(),
            handles: Handles::default(),
            payment: PaymentBridge::default(),
            requests: HashMap::new(),
            exception_hook: false,
            raised: Rc::default(),
            exceptions: VecDeque::new(),
            text: U16CString::new(),
        }
    }

    /// Reports `error` like the original's exception raise: queued for the managed hook when one is registered.
    /// A fatal or uncategorised error then breaks into the debugger (and ends the process without one). Without a
    /// registered hook the original throws a C++ exception across the C boundary; here the call returns its
    /// fallback value instead.
    pub fn raise(&mut self, error: Error) {
        self.flush();
        self.report(error);
    }

    fn report(&mut self, error: Error) {
        tracing::warn!(%error, "amdaemon exception");
        if !self.exception_hook {
            return;
        }
        let fatal = matches!(error.category(), Category::Fatal | Category::Unknown);
        self.exceptions.push_back(Box::new(ExceptionRecord::new(&error)));
        if fatal {
            debug_break();
        }
    }

    /// Reports the errors the client raised through its hook since the last report, in order.
    fn flush(&mut self) {
        let raised = std::mem::take(&mut *self.raised.borrow_mut());
        for error in raised {
            self.report(error);
        }
    }

    /// Reports the error of `result` and returns `fallback` for it.
    pub fn or_raise<T>(&mut self, result: Result<T, Error>, fallback: T) -> T {
        result.unwrap_or_else(|error| {
            self.raise(error);
            fallback
        })
    }

    /// Runs one chain of facade calls. A failing call hands the next one its fallback, which fails in turn, so
    /// only the first error is kept: the chain stops there in the original.
    pub fn chain<R>(&mut self, links: impl FnOnce(&mut Client) -> R) -> R {
        let seen = self.raised.borrow().len();
        let value = links(&mut self.client);
        self.raised.borrow_mut().truncate(seen + 1);
        value
    }

    /// Runs a chain of facade calls like [`Api::chain`] but returns its first error instead of raising it, for
    /// the exports that return their own fallback or stay silent.
    pub fn attempt<R>(&mut self, links: impl FnOnce(&mut Client) -> R) -> Result<R, Error> {
        self.attempt_steps(|client, _| Ok(links(client)))
    }

    /// [`Api::attempt`] for chains that must not go on after a failed call: [`Steps::check`] stops them there.
    pub fn attempt_steps<R>(
        &mut self,
        links: impl FnOnce(&mut Client, &Steps) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let seen = self.raised.borrow().len();
        let steps = Steps { raised: Rc::clone(&self.raised), seen };
        let value = links(&mut self.client, &steps);
        let failed = self.raised.borrow_mut().split_off(seen);
        failed.into_iter().next().map_or(value, Err)
    }

    /// [`Api::attempt`], raising the error and returning `fallback` for it.
    pub fn attempt_or<R>(&mut self, fallback: R, links: impl FnOnce(&mut Client) -> R) -> R {
        let result = self.attempt(links);
        self.or_raise(result, fallback)
    }

    pub fn set_exception_hook(&mut self, registered: bool) {
        self.exception_hook = registered;
    }

    pub fn exception_count(&self) -> usize {
        self.exceptions.len()
    }

    /// The oldest queued exception.
    pub fn front_exception(&self) -> Option<&ExceptionRecord> {
        self.exceptions.front().map(Box::as_ref)
    }

    /// Drops the oldest queued exception, or all of them.
    pub fn done_exception(&mut self, all: bool) {
        if all {
            self.exceptions.clear();
        } else {
            self.exceptions.pop_front();
        }
    }

    /// The queued exception `handle` points at (an address [`Api::front_exception`] handed out).
    pub fn exception(&self, handle: *const c_void) -> Option<&ExceptionRecord> {
        self.exceptions.iter().map(Box::as_ref).find(|record| std::ptr::addr_eq(*record, handle))
    }

    /// Copies `text` into the shared string buffer and returns it.
    pub fn shared_text(&mut self, text: &U16Str) -> *const u16 {
        self.text = U16CString::from_ustr_truncate(text);
        self.text.as_ptr()
    }

    /// Hands out `state` in the slot `(kind, indices)`: null for a refused request (an empty state), else the
    /// slot's handle, which keeps naming the latest state of that slot.
    pub fn request_handle(&mut self, kind: &'static str, indices: [u32; 3], state: RequestState) -> *mut c_void {
        if !state.is_valid() {
            return std::ptr::null_mut();
        }
        self.requests.insert((kind, indices), state);
        self.handles.get(kind, indices)
    }

    /// The request state `handle` names (a handle [`Api::request_handle`] returned).
    pub fn request_state(&self, handle: *const c_void) -> Option<&RequestState> {
        self.requests.get(&self.handles.key(handle)?)
    }
}

/// The global [`Api`]. The library is driven from the game's one IPC thread, like the original singleton; the
/// mutex only serialises access.
struct Global(Option<Box<Api>>);

// SAFETY: the client's IPC objects are bound to the thread that drives them (their completions run on that
// thread's alertable waits), which is the single thread the managed wrapper calls from. The mutex guarantees that
// no two calls touch the state at once, so moving the state between threads never races; it can only stall I/O
// that a call from another thread would wait for, as in the original.
unsafe impl Send for Global {}

static GLOBAL: Mutex<Global> = Mutex::new(Global(None));

/// Runs `f` with the process-wide [`Api`], creating it on the first call, then raises the errors the client's
/// exception hook saw while it ran. The hook is per thread, so every call registers it.
pub(crate) fn with<R>(f: impl FnOnce(&mut Api) -> R) -> R {
    let mut global = GLOBAL.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let api = global.0.get_or_insert_with(|| Box::new(Api::new()));
    let raised = Rc::clone(&api.raised);
    Client::set_exception_hook(move |error| raised.borrow_mut().push(error.clone()));
    let result = f(api);
    api.flush();
    result
}

/// `__debugbreak()`: stops in an attached debugger; without one the breakpoint exception ends the process. Off
/// Windows the process ends with `abort`, which an attached debugger also stops at.
// TODO(rust-lang/rust#133724): use `core::arch::breakpoint()` once it is stable (needs an MSRV bump). It emits the
// original's inline `__debugbreak` (`int3`) on Windows and a trap elsewhere, so both `cfg` branches and the `unsafe`
// call go.
fn debug_break() {
    #[cfg(windows)]
    {
        // SAFETY: `DebugBreak` has no preconditions.
        unsafe { windows_sys::Win32::System::Diagnostics::Debug::DebugBreak() }
    }
    #[cfg(not(windows))]
    {
        std::process::abort();
    }
}
