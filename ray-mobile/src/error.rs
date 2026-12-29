//! An error keeps its whole cause chain when it reaches the app.

use rayfish::daemon::OpError;

/// Structured error surfaced across the FFI boundary.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RayError {
    /// A method that needs the daemon was called before [`Node::start`].
    #[error("Rayfish is not running")]
    NotStarted,
    /// The supplied invite/pairing code could not be decoded.
    #[error("that code is not valid: {0}")]
    BadCode(String),
    /// Joining a network failed (dial, handshake, or admission).
    #[error("could not join: {0}")]
    JoinFailed(String),
    /// Pairing with a primary device failed.
    #[error("could not pair: {0}")]
    PairFailed(String),
    /// Any other core error: identity load, endpoint bind, create, or an
    /// unexpected protocol response.
    #[error("{0}")]
    Network(String),
    /// A backup code would not decode, or the password was wrong. The two are
    /// one case: the AEAD cannot tell them apart, so neither can the message.
    #[error("wrong password, or the backup is damaged")]
    BadBackup,
    /// [`Node::restore_identity`] found an identity already on the device and
    /// was not told to replace it. Carries the existing public key so the UI can
    /// name what it is about to overwrite. Not a failure on its own: the caller
    /// is expected to confirm with the user and call again with
    /// `replace_existing`.
    #[error("this device already has identity {0}")]
    IdentityExists(String),
    /// A restore was attempted while the node was running. The endpoint is bound
    /// to the old key, so the identity cannot change under it; stop first.
    #[error("turn Rayfish off before restoring an identity")]
    NodeRunning,
}

/// The error in words, from its `Display`. The generated bindings describe an
/// error by its variant and fields (`v1=...` in Kotlin, the case name in
/// Swift), which is not something to show a person.
#[uniffi::export]
pub fn error_message(error: RayError) -> String {
    // Sentence case for the screen; the core's own errors start lowercase.
    let text = error.to_string();
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => text,
    }
}

impl RayError {
    /// `{:#}` so an `anyhow::Error` keeps its cause chain. Plain `to_string()`
    /// printed only the outermost context, which is how a bind failure reached
    /// crash reports as just "failed to bind iroh endpoint" with the OS error
    /// that explains it cut off.
    pub(super) fn network(e: impl std::fmt::Display) -> Self {
        RayError::Network(format!("{e:#}"))
    }
}

impl From<OpError> for RayError {
    fn from(error: OpError) -> Self {
        Self::Network(error.to_string())
    }
}
