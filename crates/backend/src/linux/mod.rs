//! The Linux-only implementations of the backend, selected on Linux by
//! [`Backend::default`](crate::Backend::default) ahead of the Unix and portable ones.

#[cfg(feature = "preload")]
pub mod preload;
