use std::fmt::Debug;
use std::sync::Arc;

use crate::Unsupported;

pub trait Random: Debug + Send + Sync {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RandomError {
    #[error("no random source was supplied and this target has no built-in generator")]
    Unavailable,
    #[error("the random source failed")]
    Failed,
}

impl Random for Unsupported {
    fn fill(&self, _buf: &mut [u8]) -> Result<(), RandomError> {
        Err(RandomError::Unavailable)
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRandom;

#[cfg(not(target_arch = "wasm32"))]
impl Random for OsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(buf).map_err(|_| RandomError::Failed)
    }
}

pub(crate) fn builtin() -> Arc<dyn Random> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(OsRandom)
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(Unsupported)
    }
}
