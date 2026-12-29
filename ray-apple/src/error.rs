//! Every failure reaches the app as text it can show.

use std::fmt::Display;

use rayfish::daemon::OpError;
use thiserror::Error;

#[derive(Debug, Error, uniffi::Error)]
pub enum AppleError {
    #[error("node not started")]
    NotStarted,
    #[error("the packet tunnel is unavailable on this platform")]
    UnsupportedPlatform,
    #[error("the packet tunnel is already active")]
    AlreadyActive,
    #[error("state migration must run before the node starts")]
    AlreadyStarted,
    #[error("{0}")]
    Network(String),
}

impl From<OpError> for AppleError {
    fn from(error: OpError) -> Self {
        Self::Network(error.to_string())
    }
}

impl AppleError {
    pub(super) fn network(error: impl Display) -> Self {
        Self::Network(error.to_string())
    }
}
