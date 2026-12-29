//! Where a platform keeps Rayfish's logs, in one place: the daemon's rolling
//! files on every platform, and the unified log on macOS.

pub mod directory;
#[cfg(target_os = "macos")]
pub mod macos;
