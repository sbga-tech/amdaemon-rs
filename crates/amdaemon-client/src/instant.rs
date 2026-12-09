#[cfg(not(target_arch = "wasm32"))]
pub(crate) use std::time::Instant;

#[cfg(target_arch = "wasm32")]
pub(crate) use frozen::Instant;

#[cfg(target_arch = "wasm32")]
mod frozen {
    use std::time::Duration;

    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Instant;

    impl Instant {
        pub(crate) fn now() -> Self {
            Self
        }

        pub(crate) fn elapsed(&self) -> Duration {
            Duration::ZERO
        }

        pub(crate) fn duration_since(&self, _earlier: Self) -> Duration {
            Duration::ZERO
        }
    }
}
