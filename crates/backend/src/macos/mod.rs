//! The macOS-only parts of the backend: details of portable implementations that macOS answers differently.

#[cfg(feature = "tls")]
pub(crate) mod tls;
