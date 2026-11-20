//! Errors of the library (`amdaemon::Exception`, `spec/client/core.md` §7).
//!
//! The original raises one exception type with a category for every failure, from an invalid argument to a
//! daemon of another protocol version. Here an operation that fails returns `Err(Error)`; a failure found while
//! the library runs on its own (inside [`Client::execute`](crate::Client::execute)) is queued and drained with
//! [`Client::take_errors`](crate::Client::take_errors). The category is kept because it is behaviour: a `Fatal`
//! error means the library cannot continue (the original breaks into the debugger and terminates).

use std::borrow::Cow;
use std::fmt;
use std::panic::Location;

/// Class of an [`Error`] (the original category values `0..=4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum Category {
    /// An invalid argument: pointer, index, enum value or length.
    Logic = 0,
    /// The call is not allowed in the current state (daemon not ready, setup not done, ...).
    Operation = 1,
    /// An operating-system or protected-memory operation failed.
    Runtime = 2,
    /// The library cannot continue (for example the daemon speaks another protocol version).
    Fatal = 3,
    /// No category.
    Unknown = 4,
}

/// A failure reported by the library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    category: Category,
    message: Cow<'static, str>,
    location: &'static Location<'static>,
}

impl Error {
    /// A new error raised at the caller's location.
    #[track_caller]
    pub fn new(category: Category, message: impl Into<Cow<'static, str>>) -> Self {
        Self { category, message: message.into(), location: Location::caller() }
    }

    /// An invalid argument.
    #[track_caller]
    pub fn logic(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Category::Logic, message)
    }

    /// A call in a state that does not allow it.
    #[track_caller]
    pub fn operation(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Category::Operation, message)
    }

    /// An operating-system failure.
    #[track_caller]
    pub fn runtime(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Category::Runtime, message)
    }

    /// A failure the library cannot continue after.
    #[track_caller]
    pub fn fatal(message: impl Into<Cow<'static, str>>) -> Self {
        Self::new(Category::Fatal, message)
    }

    /// The error's category.
    pub fn category(&self) -> Category {
        self.category
    }

    /// Human-readable description.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// Where in this library the error was raised.
    pub fn location(&self) -> &'static Location<'static> {
        self.location
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} error: {}", self.category, self.message)
    }
}

impl std::error::Error for Error {}

/// The error every request needs when the daemon has not become ready (`RequestableCtrlBase.h:136`).
#[track_caller]
pub(crate) fn not_ready() -> Error {
    Error::operation("the daemon process is not ready")
}
